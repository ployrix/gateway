//! The domain wizard's engine: from "serve example.com from this upstream,
//! canonical www, HTTPS" to the routes, upstream and certificates a
//! configuration document needs. It only builds a document; validation,
//! guards, the diff preview and the apply with `base` are the management
//! API's usual path, so the panel, the terminal and the CLI get the same
//! result.
//!
//! Redirects use what the data plane already has, each a single hop whose
//! destination comes from this document, never from request headers:
//! - the canonical name on plain HTTP: `redirect_https` (301, 302, 307 or
//!   308) to `https://<that name><path?query>`;
//! - the other name (apex or `www`), on every listener: the `redirect`
//!   middleware to `https://<canonical><path?query>` (the chosen
//!   301/302/307/308).
//!
//! ACME HTTP-01 challenges are answered before routing, so the redirects
//! never block issuance. Each name has a certificate of its own: one that
//! DNS does not have yet holds up no other.
//!
//! The first domain of an installation finds neither a listener for HTTPS
//! nor automatic certificates; both are made with it. A domain that is
//! there already is changed, not made anew: what else was set on its routes
//! and its upstream since (a password, allowed addresses, a health check)
//! stays, and so does where it is served. The listeners of the route that
//! serves it say where that is, and it comes only to others whose visitors
//! had it there: from port 80 to port 443 of the same address, for one.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ployrix_gateway_config::TargetAddress;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::guard::{Resolver, private_address, refused_address};
use crate::topology;

mod circles;
mod panel_port;
mod remove;
pub(crate) use panel_port::only_the_panels;
pub use remove::removal;

/// Which name is canonical.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Canonical {
    /// The name as it was given; its twin with or without `www.` redirects
    /// to it. A name below a domain (`app.example.com`) has no twin.
    #[default]
    Auto,
    /// `www.example.com`; `example.com` redirects to it.
    Www,
    /// `example.com`; `www.example.com` redirects to it.
    Apex,
    /// Only the name given; no alias.
    None,
}

/// A domain to serve.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub domain: String,
    #[serde(default)]
    pub canonical: Canonical,
    /// Serve HTTPS with an ACME certificate and redirect plain HTTP to it.
    pub https: bool,
    /// Status of the redirects: 301, 302, 307 or 308.
    #[serde(default = "default_status")]
    pub redirect_status: u16,
    /// An existing upstream id …
    #[serde(default)]
    pub upstream: Option<String>,
    /// … or a new upstream with this target (`host:port`, or a port alone
    /// for a program on the gateway's own machine). Several, separated by
    /// commas or spaces, share the traffic. Or the absolute path of a folder
    /// whose files are the site.
    #[serde(default)]
    pub target: Option<String>,
    /// … or another website that all the domain's names redirect to: each
    /// page to the same page there, or all of them to one where the URL has
    /// a path.
    #[serde(default)]
    pub redirect_to: Option<String>,
    /// With `redirect_to`: what goes along, where it is not that.
    #[serde(default)]
    pub keep: Option<Keep>,
    /// Defaults to the upstream's tenant, or the first route's.
    #[serde(default)]
    pub tenant: Option<String>,
    /// Turns automatic certificates on where they are not yet.
    #[serde(default)]
    pub acme: Option<NewAcme>,
}

/// What of a request's address goes along to another website.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keep {
    /// Its path and its query: the same page there.
    Path,
    /// Its query: one page for all.
    Query,
    /// Nothing: one page for all.
    None,
}

/// An account with Let's Encrypt, made with the first domain.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAcme {
    /// Whether its terms of service were agreed to.
    pub agree_to_terms: bool,
    /// Where it can write to; may be left out.
    #[serde(default)]
    pub email: String,
    /// Certificates for tests, which browsers do not trust.
    #[serde(default)]
    pub staging: bool,
}

fn default_status() -> u16 {
    308
}

/// What [`plan`] built.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub document: Value,
    /// Plain-language lines: which URL goes where, with which status.
    pub notes: Vec<String>,
    /// The names it covers, the one that serves first.
    pub names: Vec<String>,
}

const MAX_NAME: usize = 253;
const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Where the installer and the container image keep certificates.
const ACME_STORAGE: &str = "/var/lib/ployrix-gateway/acme";
/// The owner of the panel's own routes and upstreams.
const SYSTEM: &str = "system";

/// A lower-case DNS name with at least two labels, no wildcard.
fn check_name(n: &str) -> Result<(), String> {
    let ok_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // (A last label of digits makes an IP address.)
    let numeric = |l: &str| l.bytes().all(|b| b.is_ascii_digit());
    let top = n.rsplit('.').next().unwrap_or_default();
    if n.len() > MAX_NAME || n.split('.').count() < 2 || !n.split('.').all(ok_label) || numeric(top)
    {
        let shown = ployrix_gateway_config::without_credentials(n);
        return Err(format!(
            "{shown:?} is not a domain name (lower-case letters, digits and '-', like example.com)"
        ));
    }
    Ok(())
}

fn slug(n: &str) -> String {
    n.replace('.', "-")
}

/// The name in what people type or paste for it: `https://example.com/` is
/// `example.com`, and `çiçek.example` its form in DNS.
fn typed_name(domain: &str) -> Result<String, String> {
    let name = domain.trim();
    let name = match name.split_once("://") {
        Some((scheme, rest)) if is_web(scheme) => rest,
        _ => name,
    };
    let name = in_dns(name.strip_suffix('/').unwrap_or(name));
    check_name(&name)?;
    Ok(name)
}

fn is_web(scheme: &str) -> bool {
    ["https", "http"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
}

/// The form a host has in DNS, without the dot it may end with.
fn in_dns(host: &str) -> String {
    let host = host.trim_end_matches('.');
    idna::domain_to_ascii(host).unwrap_or_else(|_| host.to_ascii_lowercase())
}

/// Whether `name` looks like one that is bought (`example.com`,
/// `example.com.tr`), which has a twin with `www.`, and not like one below
/// it (`app.example.com`). A guess, as good as one is without the list of
/// all registries: the plan shows what comes of it.
fn bought(name: &str) -> bool {
    /// What registries of countries sell names below.
    const KINDS: [&str; 22] = [
        "ac", "bel", "biz", "co", "com", "edu", "firm", "gen", "go", "gob", "gov", "gv", "info",
        "ltd", "name", "ne", "net", "nom", "or", "org", "tel", "web",
    ];
    match name.split('.').collect::<Vec<_>>().as_slice() {
        [_, _] => true,
        [_, kind, country] => country.len() == 2 && KINDS.contains(kind),
        _ => false,
    }
}

/// The name that serves `domain`, and the one that redirects to it.
pub fn names(domain: &str, canonical: Canonical) -> Result<(String, Option<String>), String> {
    let given = typed_name(domain)?;
    let bare = given.strip_prefix("www.").unwrap_or(&given).to_owned();
    check_name(&bare)?;
    let www = format!("www.{bare}");
    Ok(match canonical {
        Canonical::Www => (www, Some(bare)),
        Canonical::Apex => (bare, Some(www)),
        Canonical::None => (given, None),
        Canonical::Auto if !bought(&bare) => (given, None),
        Canonical::Auto if given == bare => (bare, Some(www)),
        Canonical::Auto => (www, Some(bare)),
    })
}

/// The addresses in `text`, as the configuration has them.
fn targets(text: &str) -> Result<Vec<String>, String> {
    let parts = || {
        text.split(|c: char| c == ',' || c.is_whitespace())
            .filter(|t| !t.is_empty())
    };
    // (In a socket's path it is a letter like others.)
    if parts().any(|t| t.contains('@') && !t.starts_with("unix:/")) {
        // (Not repeated: it may be a password.)
        return Err(
            "an address must not hold a user name or password (what stands before an @)".into(),
        );
    }
    let mut out: Vec<String> = Vec::new();
    for t in parts() {
        let address = target(t)?;
        if out.contains(&address) {
            return Err(format!("{t}: this address is given twice"));
        }
        out.push(address);
    }
    if out.is_empty() {
        return Err("give the address of the application".into());
    }
    Ok(out)
}

fn target(t: &str) -> Result<String, String> {
    // A scheme may be in capitals, as when it is copied from elsewhere.
    let small = (t.split_once("://")).map(|(s, a)| format!("{}://{a}", s.to_ascii_lowercase()));
    let t = small.as_deref().unwrap_or(t);
    let plain = t.strip_prefix("http://").map(|a| a.trim_end_matches('/'));
    let address = plain.unwrap_or(t);
    // (A word alone is rather a container whose port was forgotten.)
    let web = plain.is_some() || address.contains('.');
    let address = if address.parse::<u16>().is_ok_and(|port| port > 0) {
        format!("127.0.0.1:{address}")
    } else if let Some(port) = address.strip_prefix("localhost:") {
        format!("127.0.0.1:{port}")
    } else if matches!(address, "localhost" | "127.0.0.1") {
        return Err(format!(
            "{t} is this machine: give the port the application listens on, such as 3000"
        ));
    } else if web && !address.contains([':', '/']) {
        format!("{address}:80")
    } else {
        address.to_owned()
    };
    if plain.is_some() && address.contains('/') {
        return Err(format!(
            "{}: a target has no path; give the address alone, and strip or add a path on the route",
            ployrix_gateway_config::without_credentials(t)
        ));
    }
    let shown = ployrix_gateway_config::without_credentials(&address);
    if shown != address && !address.starts_with("unix:") {
        return Err(format!(
            "{shown}: a target is host:port alone, without a path or a query"
        ));
    }
    address
        .parse::<TargetAddress>()
        .map(|a| a.to_string())
        .map_err(|e| format!("{e} (10.0.0.5:8080, app:3000, or 3000 for this machine)"))
}

/// The folder `t` names, if it is the path of one.
fn folder(t: &str) -> Result<Option<String>, String> {
    if t.starts_with('~') || t == "." || t.starts_with("./") || t.starts_with("..") {
        return Err(format!(
            "{}: write the folder's whole path, such as /srv/www",
            ployrix_gateway_config::without_credentials(t)
        ));
    }
    if !t.starts_with('/') {
        return Ok(None);
    }
    let path = t.trim_end_matches('/');
    if path.is_empty() {
        return Err(
            "/ is the machine's whole file system: name the folder with the site's files".into(),
        );
    }
    Ok(Some(path.to_owned()))
}

/// What serves a domain.
enum Served {
    /// An upstream that is there.
    Upstream(String),
    /// A new one with these targets.
    Targets(Vec<String>),
    /// The files of a folder.
    Folder(String),
    /// Another site: this URL, and what goes along to it.
    Elsewhere(String, Keep),
}

/// Refuses the gateway's own address as an application's: every request
/// would come back to it.
fn not_itself(doc: &Value, targets: &[String]) -> Result<(), String> {
    let here = |ip: IpAddr| ip.is_loopback() || ip.is_unspecified();
    let listeners = doc["listeners"].as_array().into_iter().flatten();
    for on in listeners
        .filter(|l| l["protocol"] != "udp")
        .filter_map(|l| l["address"].as_str()?.parse::<SocketAddr>().ok())
    {
        for t in targets {
            let address = t.trim_start_matches("https://").parse::<SocketAddr>();
            if address.is_ok_and(|to| {
                to.port() == on.port() && (to.ip() == on.ip() || here(to.ip()) && here(on.ip()))
            }) {
                return Err(format!(
                    "{t} is this gateway itself: give the address the application listens on"
                ));
            }
        }
    }
    Ok(())
}

/// What to know about a target on "this machine" when that is a container.
pub(crate) fn in_a_container(r: &Request) -> Option<String> {
    let given = r.target.as_deref()?.trim();
    if let Ok(Some(folder)) = folder(given) {
        return Some(format!(
            "{folder} is a folder in the gateway's own container: one of the machine has to be mounted there (-v {folder}:{folder}:ro)"
        ));
    }
    let mut all = targets(given).ok()?.into_iter();
    let own = all.find(|t| {
        let address = t.trim_start_matches("https://").parse::<SocketAddr>();
        address.is_ok_and(|a| a.ip().is_loopback())
    })?;
    let (host, port) = own.rsplit_once(':')?;
    Some(format!(
        "{} is the gateway's own container, unless it shares the machine's network. Other containers go by their name; a program on the machine is host.docker.internal:{port} (on Linux with --add-host host.docker.internal:host-gateway)",
        host.trim_start_matches("https://")
    ))
}

/// Whether a certificate for `pattern` is one for `name` too.
fn covers(pattern: &str, name: &str) -> bool {
    pattern == name
        || pattern.strip_prefix('*').is_some_and(|below| {
            name.strip_suffix(below)
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        })
}

/// The listeners of a protocol, and those of them a site's visitors come to.
#[derive(Debug)]
struct Doors {
    all: Vec<String>,
    visited: Vec<String>,
}

impl Doors {
    /// Which ports are led here from outside (by a container, by a router)
    /// is not seen here: each may be the one.
    fn any(all: Vec<String>) -> Self {
        Self {
            visited: all.clone(),
            all,
        }
    }
}

/// A listener that a plan adds.
#[derive(Debug)]
struct Added {
    name: String,
    /// What to say about it.
    said: Vec<String>,
}

fn listeners(doc: &Value, protocol: &str) -> Vec<String> {
    list(doc, "listeners")
        .filter(|l| l["protocol"] == protocol)
        .filter_map(|l| l["name"].as_str().map(str::to_owned))
        .collect()
}

fn address(listener: &Value) -> Option<SocketAddr> {
    listener["address"].as_str()?.parse().ok()
}

fn is_https(doc: &Value, listener: &str) -> bool {
    list(doc, "listeners").any(|l| l["name"] == listener && l["protocol"] == "https")
}

/// The addresses for all: `0.0.0.0` is every one of IPv4, and `::` takes
/// IPv4 with it. They stand also for one that no listener has for itself.
const EVERY: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
];

/// Whether what listens on `a` is for all who come to `b`.
fn holds(a: IpAddr, b: IpAddr) -> bool {
    a == b || a.is_unspecified() && (a.is_ipv6() || b.is_ipv4())
}

/// Whether visitors come to a port without being told of it.
fn is_usual(port: u16) -> bool {
    [80, 443].contains(&port)
}

/// Whether nobody outside can reach an address.
fn is_inside(ip: IpAddr) -> bool {
    private_address(ip) || refused_address(ip)
}

/// Whether both cannot be listened on.
fn meet(a: IpAddr, b: IpAddr) -> bool {
    holds(a, b) || holds(b, a)
}

/// The listeners of a protocol on `port`, with their addresses.
fn on_port(doc: &Value, protocol: &str, port: u16) -> Vec<(Value, IpAddr)> {
    list(doc, "listeners")
        .filter(|l| l["protocol"] == protocol)
        .filter_map(|l| {
            let at = address(l).filter(|a| a.port() == port)?;
            Some((l.clone(), at.ip().to_canonical()))
        })
        .collect()
}

/// A listener for TCP, and where it is.
#[derive(Debug, Clone, PartialEq)]
struct Door {
    name: String,
    protocol: String,
    at: SocketAddr,
}

impl Door {
    fn all(doc: &Value) -> Vec<Self> {
        let one = |l: &Value| {
            Some(Self {
                name: l["name"].as_str()?.to_owned(),
                protocol: l["protocol"].as_str()?.to_owned(),
                at: address(l)?,
            })
        };
        list(doc, "listeners")
            .filter(|l| l["protocol"] != "udp")
            .filter_map(one)
            .collect()
    }

    fn is(&self, protocol: &str, port: u16) -> bool {
        self.protocol == protocol && self.at.port() == port
    }

    fn ip(&self) -> IpAddr {
        self.at.ip().to_canonical()
    }
}

impl std::fmt::Display for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.at)
    }
}

/// These listeners in words, with their addresses.
fn in_words(doors: &[&Door]) -> String {
    let all: Vec<String> = doors.iter().map(|d| d.to_string()).collect();
    all.join(" and ")
}

/// What all listens, and what of it a site is on.
#[derive(Debug)]
struct Around {
    doors: Vec<Door>,
    own: Vec<Door>,
    /// Whether its redirects lead to HTTPS, so that it was served by that, or
    /// it leads elsewhere by HTTPS already.
    had_https: bool,
}

/// What there is for those who come to a listener of a site when it changes
/// between plain HTTP and HTTPS.
#[derive(Debug)]
enum Beside {
    /// They get to these. None: they have it there already.
    These(Vec<Door>),
    /// To one for every address, while the site is kept from none.
    Every(Door),
    /// To none, and port 443 there is free for one.
    Free,
    /// To none that the site may come to.
    Lacking(Lacking),
}

/// Why there is no listener for a site, and what can be done first.
#[derive(Debug)]
struct Lacking {
    why: String,
    first: &'static str,
}

impl Lacking {
    /// With what can always be done with the route `id`.
    fn said(&self, id: &str) -> String {
        let Self { why, first } = self;
        format!("{why}: {first}put route {id} by hand on the listener that is meant")
    }
}

impl Around {
    /// For the site `name`, which `route` serves.
    fn of(doc: &Value, route: &Value, name: &str) -> Self {
        let id = route["id"].as_str().unwrap_or_default();
        let ids = route_ids(id);
        let secure = format!("https://{name}");
        let leads = |r: &Value| {
            let to_https = r["action"]["type"] == "redirect_https";
            to_https && strs(&r["hosts"]).any(|h| h == name)
                || r["middlewares"]["redirect"]["to"] == secure.as_str()
        };
        let had_https = list(doc, "routes")
            .filter(|r| ids.iter().any(|id| r["id"] == id.as_str()) || is_apart(r, id))
            .any(leads);
        let on = Self::on(doc, strs(&route["listeners"]));
        // (A site that leads elsewhere has no redirect to HTTPS where it is
        // itself.)
        let away = is_elsewhere(route) && on.own.iter().any(|d| d.protocol == "https");
        Self {
            had_https: had_https || away,
            ..on
        }
    }

    /// For one on these listeners.
    fn on<'a>(doc: &Value, names: impl Iterator<Item = &'a str>) -> Self {
        let doors = Door::all(doc);
        let own = names
            .filter_map(|l| doors.iter().find(|d| d.name == l))
            .filter(|d| matches!(d.protocol.as_str(), "http" | "https"))
            .cloned()
            .collect();
        Self {
            doors,
            own,
            had_https: false,
        }
    }

    /// The listener that gets who comes to `port` of `ip`: the one for that
    /// very address, or else one for all.
    fn gets(&self, ip: IpAddr, port: u16) -> Option<&Door> {
        let at = |ip: IpAddr| {
            let mut doors = self.doors.iter();
            doors.find(|d| d.at.port() == port && d.ip() == ip)
        };
        let mut every = EVERY.into_iter().filter(|every| holds(*every, ip));
        at(ip).or_else(|| every.find_map(at))
    }

    /// The addresses that some listener has for itself, and the others.
    fn addresses(&self) -> Vec<IpAddr> {
        let mut all: Vec<IpAddr> = self.doors.iter().map(Door::ip).chain(EVERY).collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    /// The listeners that get those who come to `port` of these addresses,
    /// each once.
    fn who_get(&self, port: u16, these: impl Fn(IpAddr) -> bool) -> Vec<Option<&Door>> {
        let mut out = Vec::new();
        for ip in self.addresses().into_iter().filter(|ip| these(*ip)) {
            let there = self.gets(ip, port);
            if !out.contains(&there) {
                out.push(there);
            }
        }
        out
    }

    /// Those on `port` that get who comes to `door` on its own.
    fn instead(&self, door: &Door, port: u16) -> Vec<Option<&Door>> {
        self.who_get(port, |ip| self.gets(ip, door.at.port()) == Some(door))
    }

    /// Whether visitors come to a listener by themselves: port 80, and port
    /// 443 of an address where it is there too.
    fn is_visited(&self, door: &Door) -> bool {
        let mut plain = self.instead(door, 80).into_iter().flatten();
        door.is("http", 80) || door.is("https", 443) && plain.any(|d| d.protocol == "http")
    }

    fn is_own(&self, door: &Door) -> bool {
        self.own.contains(door)
    }

    /// Whether all who come to `door` can come to the site: on port 80 or 443
    /// of the same address, which are open to everyone, or on another port if
    /// that of `door` is one too.
    fn is_open_to(&self, door: &Door) -> bool {
        let usual = is_usual(door.at.port());
        let find = |ip: &IpAddr| {
            let mut own = self.own.iter().filter(|d| is_usual(d.at.port()) || !usual);
            own.any(|d| self.gets(*ip, d.at.port()) == Some(d))
        };
        let mut come = self.addresses();
        come.retain(|ip| self.gets(*ip, door.at.port()) == Some(door));
        come.iter().all(find)
    }

    /// Why a site on port 80 is not to come to a listener for HTTPS on every
    /// address, if there is a reason: it would be served where it is not now,
    /// or where nobody outside could come to it.
    fn held_back(&self) -> Option<String> {
        let without: Vec<&Door> = (self.doors.iter())
            .filter(|d| d.protocol == "http" && !self.is_own(d) && !self.is_open_to(d))
            .collect();
        if !without.is_empty() {
            return Some(format!("is not on {}", in_words(&without)));
        }
        // Whoever took it off HTTPS by hand did not want it there.
        if self.had_https {
            return Some("had HTTPS before and is not on it".into());
        }
        let on_80 = self.own.iter().filter(|d| d.is("http", 80));
        let ips: Vec<IpAddr> = on_80.map(Door::ip).collect();
        let inside = |ip: &IpAddr| !ip.is_unspecified() && is_inside(*ip);
        ips.iter().all(inside).then(|| {
            let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
            format!("is served inside only, at {}", ips.join(" and "))
        })
    }

    /// What takes the place of `from`, one of its own, for the other of
    /// plain HTTP and HTTPS. Its operator may have taken the site off a
    /// listener, or never put it there, for a reason that is not seen here:
    /// it comes to none whose visitors did not have it.
    fn beside(&self, from: &Door) -> Beside {
        if self.is_visited(from) {
            self.beside_visited(from)
        } else {
            self.beside_another(from)
        }
    }

    /// From port 80 to port 443, or back: those who come to the one come to
    /// the other of the same address.
    fn beside_visited(&self, from: &Door) -> Beside {
        let port = from.at.port();
        let (to, what, usual) = if from.protocol == "http" {
            ("https", "HTTPS", 443)
        } else {
            ("http", "plain HTTP", 80)
        };
        let ip = from.ip();
        let lacking = |why: String, first| Beside::Lacking(Lacking { why, first });
        let there = self.instead(from, usual);
        let has = |d: &Door| d.protocol == to && self.is_own(d);
        if there.iter().all(|d| d.is_some_and(has)) {
            return Beside::These(Vec::new());
        }
        let there: Vec<&Door> = there.into_iter().flatten().collect();
        let of_kind: Vec<&Door> = (there.iter().copied())
            .filter(|d| d.protocol == to)
            .collect();
        // All of its visitors had the site on the other of the two ports.
        let same = |d: &Door| {
            let before = self.instead(d, port);
            before.iter().all(|b| b.is_some_and(|b| self.is_own(b)))
        };
        let these: Vec<Door> = (self.doors.iter())
            .filter(|d| of_kind.contains(d) && same(d))
            .cloned()
            .collect();
        if !these.is_empty() {
            return Beside::These(these);
        }
        if let Some(d) = of_kind.first() {
            let why = if to == "https" {
                match self.held_back() {
                    None => return Beside::Every((*d).clone()),
                    Some(why) => why,
                }
            } else {
                let without: Vec<&Door> = (self.instead(d, port).into_iter().flatten())
                    .filter(|b| !self.is_own(b))
                    .collect();
                if without.is_empty() {
                    "is not served on every one now".to_owned()
                } else {
                    format!("is not on {}", in_words(&without))
                }
            };
            return lacking(
                format!("listener {d} is for {what} on every address, but the site {why}"),
                "",
            );
        }
        if let Some(d) = there.first() {
            // (It has another here: its operator knows how one comes to it.)
            if (self.own.iter()).any(|own| own.protocol == to && holds(own.ip(), ip)) {
                return Beside::These(Vec::new());
            }
            return lacking(
                format!(
                    "port {usual} is that of listener {} ({}), and visitors come to it for {what}",
                    d.name, d.protocol
                ),
                "give that one another port, or ",
            );
        }
        let would = self.who_get(port, |a| holds(ip, a) && self.gets(a, usual).is_none());
        let without: Vec<&Door> = (would.into_iter().flatten())
            .filter(|d| !self.is_own(d))
            .collect();
        if without.is_empty() {
            return Beside::Free;
        }
        lacking(
            format!(
                "one for {what} on {} would be for every address, but the site is not on {}",
                SocketAddr::new(ip, usual),
                in_words(&without)
            ),
            "",
        )
    }

    /// From a port that visitors do not come to by themselves: the listener
    /// at the same address, if it is the only one that can be meant. One on
    /// port 80 or 443 is not, also where nothing listens on the other of the
    /// two: everybody would come to the site there.
    fn beside_another(&self, from: &Door) -> Beside {
        let (to, what) = if from.protocol == "http" {
            ("https", "HTTPS")
        } else {
            ("http", "plain HTTP")
        };
        let ip = from.ip();
        let lacking = |why: String, first| Beside::Lacking(Lacking { why, first });
        if (self.own.iter()).any(|d| d.protocol == to && holds(d.ip(), ip)) {
            return Beside::These(Vec::new());
        }
        let (visited, may): (Vec<&Door>, Vec<&Door>) = (self.doors.iter())
            .filter(|d| d.protocol == to && holds(ip, d.ip()))
            .filter(|d| ip.is_unspecified() == d.ip().is_unspecified())
            .partition(|d| is_usual(d.at.port()));
        match may.as_slice() {
            [one] if self.is_open_to(one) => Beside::These(vec![(*one).clone()]),
            // (Another that is for one address alone has some of its visitors.)
            [one] => {
                let there = self.instead(one, from.at.port());
                let without: Vec<&Door> = (there.into_iter().flatten())
                    .filter(|d| !self.is_own(d))
                    .collect();
                lacking(
                    format!(
                        "listener {one} is for {what} on every address, but the site is not on {}",
                        in_words(&without)
                    ),
                    "",
                )
            }
            [] if visited.is_empty() => {
                let wider: Vec<&Door> = (self.doors.iter())
                    .filter(|d| d.protocol == to && holds(d.ip(), ip))
                    .collect();
                let mut why = format!("nothing listens for {what} at {ip}");
                if !wider.is_empty() {
                    why += &format!(" alone, and {} is for others too", in_words(&wider));
                }
                lacking(why, "add a listener there, or ")
            }
            [] => lacking(
                format!(
                    "for {what} only {} listens at {ip}, where visitors come",
                    in_words(&visited)
                ),
                "add another listener there, or ",
            ),
            several => lacking(
                format!("{} listen for {what} at {ip}", in_words(several)),
                "",
            ),
        }
    }
}

/// Where the routes of a site go.
#[derive(Debug)]
struct Places {
    /// The one that serves it.
    site: Vec<String>,
    /// With HTTPS: a new one that leads there from plain HTTP.
    plain: Vec<String>,
    /// What the site comes to in the place of a listener that it leaves.
    instead: Vec<(String, Vec<String>)>,
    /// Those of `site` that visitors come to.
    visited: Vec<String>,
}

impl Places {
    /// A new site is served wherever something listens for it.
    fn of_a_new_site(
        doc: &mut Value,
        https: bool,
        notes: &mut Vec<String>,
    ) -> Result<Self, String> {
        let plain = listeners(doc, "http");
        let (doors, plain) = if https {
            let (doors, added) = https_doors(doc, notes)?;
            notes.extend(added.into_iter().flat_map(|a| a.said));
            (doors, plain)
        } else {
            (Doors::any(plain), Vec::new())
        };
        Ok(Self {
            site: doors.all,
            plain,
            instead: Vec::new(),
            visited: doors.visited,
        })
    }

    /// One that is planned again stays on the listeners that its route `old`
    /// is on. Where those are not for what is asked, it goes to the ones
    /// beside them ([`Around::beside`]). Its redirects have no say in this:
    /// an operator who keeps the site inside may have left them outside.
    ///
    /// `stays`: it is answered on what it leaves as well.
    fn again(
        doc: &mut Value,
        name: &str,
        old: &Value,
        https: bool,
        stays: bool,
        notes: &mut Vec<String>,
    ) -> Result<Self, String> {
        let id = old["id"].as_str().unwrap_or_default();
        let around = Around::of(doc, old, name);
        if around.own.is_empty() {
            return Err(format!(
                "route {id} is on no listener of this configuration: put it on one by hand first"
            ));
        }
        let (kind, what, usual) = if https {
            ("https", "HTTPS", 443)
        } else {
            ("http", "plain HTTP", 80)
        };
        let (keep, leave): (Vec<&Door>, Vec<&Door>) =
            around.own.iter().partition(|d| d.protocol == kind);
        // (Beside a listener of its own the panel's is none for the site.)
        if https
            && keep.is_empty()
            && let Some(why) = panel_port::waits(doc)
        {
            return Err(why);
        }
        let mut instead = Vec::new();
        let (mut free, mut lacking) = (Vec::new(), Vec::new());
        // Whether those who come to port 80 or 443 have it afterwards. (All
        // who had it do where it stays: HTTPS on any port is enough then.)
        let mut visited = keep.iter().any(|d| stays || d.at.port() == usual);
        for from in leave.iter().copied() {
            let to = match around.beside(from) {
                Beside::These(doors) => doors,
                Beside::Every(door) => {
                    let note = format!(
                        "listener {door} listens on every address, also on those that have no plain HTTP on port 80"
                    );
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                    vec![door]
                }
                Beside::Free => {
                    free.push(from);
                    continue;
                }
                Beside::Lacking(why) => {
                    lacking.push((from, why));
                    continue;
                }
            };
            visited |= around.is_visited(from);
            let to = to.into_iter().filter(|d| !around.is_own(d));
            instead.push((from.name.clone(), to.map(|d| d.name).collect()));
        }
        if visited {
            // HTTPS at one address will do: a listener is added for a site
            // that would have it at none.
            lacking.extend(free.drain(..).map(|from| {
                let why = format!("nothing listens on port 443 of {}", from.ip());
                let first = "add a listener for HTTPS there, or ";
                (from, Lacking { why, first })
            }));
        }
        let plain = on_port(doc, "http", 80);
        let beside = (free.iter())
            .filter_map(|from| plain.iter().find(|(l, _)| l["name"] == from.name.as_str()))
            .cloned()
            .collect();
        for (from, added) in free.iter().zip(add_https(doc, beside)?) {
            visited = true;
            instead.push((from.name.clone(), vec![added.name]));
            notes.extend(added.said);
        }
        let came = instead.iter().flat_map(|(_, to): &(_, Vec<String>)| to);
        let site = each_once(names_of(&keep).iter().chain(came));
        // Turned away from where they come, or from everywhere.
        let mut lost = lacking.iter().filter(|_| !visited && !stays);
        let refused = (lost.find(|(from, _)| around.is_visited(from)))
            .or_else(|| lacking.first().filter(|_| site.is_empty()));
        if let Some((_, why)) = refused {
            let own: Vec<&Door> = around.own.iter().collect();
            return Err(format!(
                "{name} is served on listener {} alone, and {}",
                names_of(&own).join(" and "),
                why.said(id)
            ));
        }
        // (Who comes there may come to one of the others that it is on now.)
        let now = Around::on(doc, site.iter().map(String::as_str));
        lacking.retain(|(from, _)| !now.is_open_to(from));
        notes.extend(lacking.iter().map(|(from, why)| {
            format!(
                "{name} has no {what} beside listener {from}: {}",
                why.said(id)
            )
        }));
        let mut plain = Vec::new();
        if https {
            plain = names_of(&leave);
            for d in &keep {
                if let Beside::These(doors) = around.beside(d) {
                    plain.extend(doors.into_iter().map(|d| d.name));
                }
            }
        }
        Ok(Self {
            visited: site.clone(),
            site,
            plain: each_once(&plain),
            instead,
        })
    }

    /// The listeners for a redirect of the site that was on `on`: these, and
    /// where the site left one that both were on, what it came to instead.
    fn along(&self, on: &[String]) -> Vec<String> {
        let left = self.instead.iter().filter(|(from, _)| on.contains(from));
        each_once(on.iter().chain(left.flat_map(|(_, to)| to)))
    }
}

/// The names of these listeners.
fn names_of(doors: &[&Door]) -> Vec<String> {
    doors.iter().map(|d| d.name.clone()).collect()
}

/// All of these, each once.
fn each_once<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    out
}

/// Whether a route is one of the site with these `names`, whatever its id.
fn is_of(route: &Value, names: &[String]) -> bool {
    let twin = twin(&names[0]);
    strs(&route["hosts"]).any(|h| h == twin || names.iter().any(|n| n == h))
}

/// The listeners for HTTPS of a new site. Where plain HTTP is on port 80,
/// visitors come to port 443 of the same address for HTTPS, and one is added
/// there unless there is one: another on a port of its own (for a panel) is
/// none of theirs.
fn https_doors(doc: &mut Value, notes: &mut Vec<String>) -> Result<(Doors, Vec<Added>), String> {
    let all = listeners(doc, "https");
    let plain = on_port(doc, "http", 80);
    if plain.is_empty() {
        if all.is_empty() {
            return Err("the configuration has no HTTPS listener, and none for plain HTTP on port 80 to put one beside; add an HTTPS listener first, or move plain HTTP to port 80 once no other web server has it".into());
        }
        if let Some(why) = panel_port::waits(doc) {
            return Err(why);
        }
        return Ok((Doors::any(all), Vec::new()));
    }
    let secure = on_port(doc, "https", 443);
    let visited: Vec<String> = (secure.iter())
        .filter(|(_, ip)| plain.iter().any(|(_, p)| meet(*ip, *p)))
        .filter_map(|(l, _)| l["name"].as_str().map(str::to_owned))
        .collect();
    if !visited.is_empty() {
        let without: Vec<String> = (plain.iter())
            .filter(|(_, ip)| !secure.iter().any(|(_, s)| meet(*s, *ip)))
            .map(|(_, ip)| ip.to_string())
            .collect();
        if !without.is_empty() {
            notes.push(format!(
                "{}: plain HTTP is served there, and HTTPS is not (no listener on port 443)",
                without.join(", ")
            ));
        }
        return Ok((Doors { all, visited }, Vec::new()));
    }
    let taken = list(doc, "listeners")
        .filter(|l| l["protocol"] != "udp")
        .find(|l| {
            address(l)
                .filter(|a| a.port() == 443)
                .is_some_and(|a| plain.iter().any(|(_, p)| meet(a.ip().to_canonical(), *p)))
        });
    if let Some(l) = taken {
        let (name, protocol) = (l["name"].as_str(), l["protocol"].as_str());
        let theirs = format!(
            "port 443 is that of listener {} ({})",
            name.unwrap_or("?"),
            protocol.unwrap_or("?")
        );
        if all.is_empty() {
            return Err(format!(
                "{theirs}, and visitors come to it for HTTPS: give that one another port first"
            ));
        }
        return Ok((Doors::any(all), Vec::new()));
    }
    let added = add_https(doc, plain)?;
    let visited: Vec<String> = added.iter().map(|a| a.name.clone()).collect();
    let all = all.into_iter().chain(visited.iter().cloned()).collect();
    Ok((Doors { all, visited }, added))
}

/// Adds a listener on port 443 beside each of these for plain HTTP.
fn add_https(doc: &mut Value, beside: Vec<(Value, IpAddr)>) -> Result<Vec<Added>, String> {
    let list = doc["listeners"]
        .as_array_mut()
        .ok_or("the configuration has no listeners")?;
    let mut added = Vec::new();
    for (beside, ip) in beside {
        let at = SocketAddr::new(ip, 443);
        let name = numbered("websecure")
            .find(|n| !list.iter().any(|l| l["name"] == n.as_str()))
            .unwrap_or_default();
        list.push(json!({"name": name, "address": at.to_string(), "protocol": "https"}));
        let mut said = vec![format!("a listener for HTTPS on {at}")];
        // Whose word about the client's address is believed is an owner's
        // choice, and made for each listener.
        if strs(&beside["trusted_proxies"]).next().is_some() {
            said.push(format!(
                "listener {} trusts the proxies in front of it, {name} trusts none yet: set trusted_proxies (and proxy_protocol) there too if HTTPS comes through them",
                beside["name"].as_str().unwrap_or("?")
            ));
        }
        added.push(Added { name, said });
    }
    Ok(added)
}

/// `name`, `name-2`, `name-3` and so on, without an end.
pub(crate) fn numbered(name: &str) -> impl Iterator<Item = String> + use<> {
    let further = (2u32..).map({
        let name = name.to_owned();
        move |n| format!("{name}-{n}")
    });
    std::iter::once(name.to_owned()).chain(further)
}

/// Where Let's Encrypt can write to, as the configuration has it.
fn contact(email: &str) -> Result<Option<String>, String> {
    let given = email.trim();
    let address = match given.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("mailto:") => &given[7..],
        _ => given,
    };
    if address.is_empty() {
        return Ok(None);
    }
    let whole = address
        .split_once('@')
        .is_some_and(|(who, at)| !who.is_empty() && at.contains('.'));
    if !whole || address.contains(char::is_whitespace) {
        return Err(format!("{given:?} is not an e-mail address"));
    }
    Ok(Some(format!("mailto:{address}")))
}

/// The way to a certificate while automatic ones are off.
const TO_GET_ONE: &str = "agree to Let's Encrypt's terms of service to get one, or add your own under Certificates first";

/// A refusal of [`plan`], or a line of an import's report, for somebody who
/// is no owner, and can neither turn automatic certificates on nor add one
/// nor move a listener.
pub fn for_no_owner(why: &str) -> String {
    why.replace(
        panel_port::PLAIN_HTTP_FIRST,
        "plain HTTP has to be on port 80 first (an owner can move the listener there)",
    )
    .replace(
        crate::migrate::NEEDS_PORT_80,
        "needs a listener for HTTPS: the one there is on a port that is the panel's alone. Plain HTTP has to be on port 80 first (an owner can move the listener there); then import again",
    )
    .replace(
        TO_GET_ONE,
        "an owner has to turn automatic certificates on, or add one for it under Certificates, first",
    )
    .replace(
        crate::migrate::NEEDS_A_CERTIFICATE,
        "needs a certificate: an owner has to turn automatic certificates on, or add one for it; then import again",
    )
}

/// Turns automatic certificates on. Where they are on already nothing is
/// changed, and what was asked for otherwise is said.
fn set_up_acme(
    doc: &mut Value,
    new: Option<&NewAcme>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let acme = &doc["acme"];
    if acme.is_object() {
        let directory = acme["directory_url"].as_str().unwrap_or_default();
        let staging = directory == LETS_ENCRYPT_STAGING;
        if staging {
            notes.push(format!(
                "certificates come from Let's Encrypt's test environment (staging), and browsers do not trust them: set acme.directory_url to {LETS_ENCRYPT} for real ones"
            ));
        } else if new.is_some_and(|n| n.staging) {
            notes.push(format!(
                "automatic certificates are on already and come from {directory}, not from the test environment"
            ));
        }
        if let Some(to) = new.map(|n| contact(&n.email)).transpose()?.flatten()
            && !strs(&acme["contact"]).any(|c| c == to)
        {
            notes.push(format!(
                "automatic certificates are on already: {} is not added to acme.contact",
                to.trim_start_matches("mailto:")
            ));
        }
        return Ok(());
    }
    let new = new.filter(|n| n.agree_to_terms).ok_or(TO_GET_ONE)?;
    let contact = contact(&new.email)?;
    let directory = if new.staging {
        LETS_ENCRYPT_STAGING
    } else {
        LETS_ENCRYPT
    };
    doc["acme"] = json!({"directory_url": directory, "agree_to_terms": true,
                         "storage_dir": ACME_STORAGE, "certificates": []});
    if let Some(to) = contact {
        doc["acme"]["contact"] = json!([to]);
    }
    notes.push(if new.staging {
        format!(
            "certificates for tests from Let's Encrypt (staging), which browsers do not trust: set acme.directory_url to {LETS_ENCRYPT} for real ones afterwards"
        )
    } else {
        "automatic certificates from Let's Encrypt".to_owned()
    });
    Ok(())
}

/// What sites with HTTPS need and a new installation does not have, for an
/// import of several at once. The document is changed; [`Brought::keep`]
/// takes out again what nothing came to use.
#[derive(Debug, Default)]
pub(crate) struct Brought {
    listeners: Vec<Added>,
    /// Whether automatic certificates were turned on.
    acme: bool,
    said: Vec<String>,
}

impl Brought {
    /// Adds a listener for HTTPS where visitors come for it and there is
    /// none, and automatic certificates where they are off and `new` agrees
    /// to them.
    pub(crate) fn add(doc: &mut Value, new: Option<&NewAcme>) -> Result<Self, String> {
        let mut brought = Self::default();
        // (What it says about one that is there already is no news here.)
        if let Ok((_, added)) = https_doors(doc, &mut Vec::new()) {
            brought.listeners = added;
        }
        let there = doc["acme"].is_object();
        if there || new.is_some_and(|n| n.agree_to_terms) {
            set_up_acme(doc, new, &mut brought.said)?;
            brought.acme = !there;
        }
        Ok(brought)
    }

    /// What `doc` uses of it stays and is said in `notes`; the rest goes. (A
    /// listener for HTTPS without a certificate would be no valid document.)
    /// `ordered`: whether certificates are to be had.
    pub(crate) fn keep(self, doc: &mut Value, ordered: bool, notes: &mut Vec<String>) {
        for l in self.listeners {
            if list(doc, "routes").any(|r| strs(&r["listeners"]).any(|on| on == l.name)) {
                notes.extend(l.said);
            } else if let Some(all) = doc["listeners"].as_array_mut() {
                all.retain(|x| x["name"] != l.name.as_str());
            }
        }
        if ordered {
            notes.extend(self.said);
        } else if self.acme
            && let Some(doc) = doc.as_object_mut()
        {
            doc.remove("acme");
        }
    }
}

/// The names a document has certificates for.
#[derive(Debug, Default)]
pub(crate) struct Certified {
    /// The certificate of a name, or of a wildcard as it is written.
    of: HashMap<String, String>,
    names: HashSet<String>,
}

impl Certified {
    pub(crate) fn read(doc: &Value) -> Self {
        let mut out = Self::default();
        for c in list(doc, "certificates").chain(list(&doc["acme"], "certificates")) {
            let name = c["name"].as_str().unwrap_or_default();
            out.names.insert(name.to_owned());
            for h in strs(&c["hosts"]) {
                out.of.entry(h.to_owned()).or_insert_with(|| name.into());
            }
        }
        out
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.of.is_empty()
    }

    /// The certificate for `host`, by its name or its wildcard's.
    pub(crate) fn covering(&self, host: &str) -> Option<&str> {
        let wild = || self.of.get(&format!("*.{}", host.split_once('.')?.1));
        self.of.get(host).or_else(wild).map(String::as_str)
    }

    /// Whether an authority can be asked for one: it hears about a wildcard
    /// by DNS only.
    pub(crate) fn can_be_had(doc: &Value, host: &str) -> bool {
        let dns = ["dns_provider", "dns_hook"];
        doc["acme"].is_object()
            && (!host.starts_with("*.") || dns.iter().any(|k| doc["acme"][*k].is_object()))
    }

    /// Has the gateway get one for `hosts`, under `name` or that with a
    /// number. Returns what it is called. Settings (a challenge) are those
    /// of `like`.
    pub(crate) fn order(
        &mut self,
        doc: &mut Value,
        name: &str,
        hosts: &[String],
        like: Option<&str>,
    ) -> Result<String, String> {
        let acme = doc["acme"]
            .as_object_mut()
            .ok_or("the acme section is not an object")?;
        let all = acme
            .entry("certificates")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("acme.certificates is not a list")?;
        let name = numbered(name)
            .find(|n| !self.names.contains(n))
            .unwrap_or_default();
        let mut entry = json!({"name": name, "hosts": hosts});
        let like = like.and_then(|like| all.iter().find(|c| c["name"] == like));
        if hosts.iter().any(|h| h.starts_with("*.")) {
            entry["challenge"] = json!("dns-01");
        } else if let Some(challenge) = like.and_then(|c| c.get("challenge")) {
            entry["challenge"] = challenge.clone();
        }
        all.push(entry);
        self.names.insert(name.clone());
        for h in hosts {
            self.of.insert(h.clone(), name.clone());
        }
        Ok(name)
    }
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn strs(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

/// What a field of a request says, if anything.
fn given(text: &Option<String>) -> Option<&str> {
    text.as_deref().map(str::trim).filter(|t| !t.is_empty())
}

/// The listeners of the route `id`.
fn listeners_of(doc: &Value, id: &str) -> Vec<String> {
    let route = list(doc, "routes").find(|r| r["id"] == id);
    let on = route.into_iter().flat_map(|r| strs(&r["listeners"]));
    on.map(str::to_owned).collect()
}

/// Whether a route is for some paths of its hosts only.
fn is_for_some_paths(route: &Value) -> bool {
    ["path_prefix", "path_exact", "path_regex"]
        .iter()
        .any(|k| is_set(k, &route[*k]))
}

/// Whether a route leads all of its visitors to another place.
fn is_elsewhere(route: &Value) -> bool {
    let action = &route["action"]["type"];
    action == "redirect" || action == "redirect_https" || topology::away(route).is_some()
}

/// The listeners on which a route of the site `id` answers for `name` itself:
/// with an application or files, not with a redirect or a status alone.
fn answers_on<'a>(doc: &'a Value, id: &str, name: &str) -> Vec<&'a str> {
    let ids = route_ids(id);
    list(doc, "routes")
        .filter(|r| ids.iter().any(|id| r["id"] == id.as_str()) || is_apart(r, id))
        .filter(|r| !is_elsewhere(r) && r["action"]["type"] != "respond")
        .filter(|r| strs(&r["hosts"]).any(|h| covers(h, name)))
        .flat_map(|r| strs(&r["listeners"]))
        .collect()
}

/// What to say of an operator's own routes for some paths of the site `id`,
/// which is planned again. Refuses the plan where the site itself comes to
/// answer on a listener without such a route: there its paths would be the
/// site's, without what the route asks of visitors. It is asked for all names
/// that the site has afterwards, also those the plan is not about.
fn stays_beside(before: &Value, doc: &Value, id: &str) -> Result<Vec<String>, String> {
    let ids = route_ids(id);
    let its = |r: &Value| ids.iter().any(|id| r["id"] == id.as_str()) || is_apart(r, id);
    let names: HashSet<&str> = (list(doc, "routes").filter(|r| its(r)))
        .flat_map(|r| strs(&r["hosts"]))
        .collect();
    let mut notes = Vec::new();
    for route in list(before, "routes").filter(|r| !its(r) && is_for_some_paths(r)) {
        let of = route["id"].as_str().unwrap_or("?");
        let path = topology::shown_path(route);
        for name in hosts_of(route) {
            let was = answers_on(before, id, name);
            let mut new = answers_on(doc, id, name);
            new.retain(|l| !was.contains(l) && !strs(&route["listeners"]).any(|x| x == *l));
            if let Some(new) = new.first() {
                return Err(format!(
                    "{name} would be served on listener {new}, where route {of} for its path {path} is not: add that listener to the route first"
                ));
            }
        }
        if hosts_of(route).iter().any(|h| names.contains(h)) {
            notes.push(format!("route {of} for the path {path} stays as it is"));
        }
    }
    Ok(notes)
}

/// Whether the wizard made a site with the main name `main` that has `name`
/// as its other one.
fn is_under(doc: &Value, main: &str, name: &str) -> bool {
    route_of(doc, name).is_none()
        && route_of(doc, main).is_some_and(|id| {
            let ids = route_ids(id);
            routes_for(doc, name)
                .iter()
                .any(|r| ids.iter().any(|id| r["id"] == id.as_str()))
        })
}

/// The id of the route that serves `name`, if this wizard made it.
pub fn route_of<'a>(doc: &'a Value, name: &str) -> Option<&'a str> {
    let base = format!("domain-{}", slug(name));
    list(doc, "routes")
        .filter(|r| strs(&r["hosts"]).any(|h| h == name))
        .filter_map(|r| r["id"].as_str())
        .find(|id| is_numbered(id, &base))
}

/// Whether `id` is `base` or that with a number.
fn is_numbered(id: &str, base: &str) -> bool {
    id.strip_prefix(base).is_some_and(|rest| {
        let number = rest.strip_prefix('-').unwrap_or_default();
        rest.is_empty() || !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The ids of a site's routes: the one that serves, the one that leads from
/// plain HTTP to it, and that of the other name.
fn route_ids(id: &str) -> [String; 3] {
    [
        id.to_owned(),
        format!("{id}-to-https"),
        format!("{id}-alias"),
    ]
}

/// Whether a route is for hosts that an earlier plan set apart from the site
/// `id` ([`Site::set_apart`]).
fn is_apart(route: &Value, id: &str) -> bool {
    let its = route["id"].as_str().unwrap_or_default();
    // (A site of its own may have such an id too: shop-example.more has.)
    let own = |host: &str| is_numbered(its, &format!("domain-{}", slug(host)));
    is_numbered(its, &format!("{id}-more")) && !strs(&route["hosts"]).any(own)
}

/// Whether two routes are the same but for their hosts and where they are.
fn is_like(a: &Value, b: &Value) -> bool {
    let rest = |r: &Value| {
        let mut r = r.clone();
        for key in ["id", "hosts", "listeners"] {
            r[key] = Value::Null;
        }
        r
    };
    rest(a) == rest(b)
}

/// Whether two routes have a host in common, by its name or a wildcard.
fn share_a_host(a: &Value, b: &Value) -> bool {
    let mut hosts = strs(&a["hosts"]).filter(|h| *h != "*");
    hosts.any(|x| strs(&b["hosts"]).any(|y| covers(x, y) || covers(y, x)))
}

/// The routes for hosts that earlier plans set apart from a site.
#[derive(Debug, Default)]
struct Apart<'a> {
    /// These go along when the site is planned again.
    along: Vec<&'a Value>,
    /// These stay what they are.
    behind: Vec<&'a Value>,
}

impl<'a> Apart<'a> {
    /// Those of the site `name`, which the route `old` serves and which is to
    /// be in `tenant`. One goes along as long as it only leads there, or is
    /// what a plan made it: the route of the site for other hosts. What one of
    /// the two was changed to since is not to come to the hosts of the other,
    /// and neither does the site to listeners where it is not.
    fn of(doc: &'a Value, old: &Value, name: &str, tenant: &str) -> Self {
        let id = old["id"].as_str().unwrap_or_default();
        let around = Around::of(doc, old, name);
        let open = |l: &str| {
            let door = around.doors.iter().find(|d| d.name == l);
            door.is_some_and(|d| around.is_open_to(d))
        };
        let leads = |r: &Value| {
            only_leads(r, name) && (r["tenant"] == old["tenant"] || r["tenant"] == tenant)
        };
        let (mut along, mut behind): (Vec<&Value>, Vec<&Value>) = list(doc, "routes")
            .filter(|r| is_apart(r, id))
            .partition(|r| leads(r) || is_like(r, old) && strs(&r["listeners"]).all(open));
        // One host is not of two tenants: it stays where another route has it
        // that does.
        let ids = route_ids(id);
        while let Some(n) = along.iter().position(|a| {
            let stays =
                |r: &&Value| !ids.iter().any(|id| r["id"] == id.as_str()) && !along.contains(r);
            a["tenant"] != tenant
                && (list(doc, "routes").filter(stays))
                    .any(|r| r["tenant"] != tenant && share_a_host(a, r))
        }) {
            behind.push(along.remove(n));
        }
        Self { along, behind }
    }

    /// What to say of those that stay behind when the site `name`, `old`
    /// before, leads to another place (`moved`) or goes to another tenant.
    fn said(
        &self,
        before: &Value,
        old: &Value,
        name: &str,
        tenant: &str,
        moved: bool,
    ) -> Vec<String> {
        let place = leads_to(before, old);
        let leaves = old["tenant"] != tenant;
        let mut out = Vec::new();
        // (One that led elsewhere already is no news.)
        for r in (self.behind.iter()).filter(|r| leads_to(before, r) == place) {
            let theirs = r["tenant"].as_str().filter(|t| leaves && *t != tenant);
            let of = match theirs {
                Some(t) => format!(" for tenant {t}"),
                None if moved => String::new(),
                None => continue,
            };
            let (hosts, id) = (hosts_of(r), r["id"].as_str().unwrap_or("?"));
            let do_not = if hosts.len() > 1 {
                "do not"
            } else {
                "does not"
            };
            out.push(format!(
                "{} {do_not} go along with {name}: route {id} still leads to {place}{of}",
                hosts.join(", ")
            ));
        }
        out
    }
}

fn hosts_of(route: &Value) -> Vec<&str> {
    strs(&route["hosts"]).collect()
}

/// Refuses a site in `tenant`, with the routes that go along, where a route in
/// another one has one of its hosts: such a document would not be valid.
fn one_tenant(doc: &Value, id: &str, name: &str, tenant: &str) -> Result<(), String> {
    let ids = route_ids(id);
    let its = |r: &&Value| ids.iter().any(|id| r["id"] == id.as_str()) || is_apart(r, id);
    let site: Vec<&Value> = (list(doc, "routes").filter(its))
        .filter(|r| r["tenant"] == tenant)
        .collect();
    let mut others = list(doc, "routes").filter(|r| r["tenant"] != tenant);
    match others.find(|r| site.iter().any(|its| share_a_host(r, its))) {
        None => Ok(()),
        Some(r) => Err(format!(
            "{name} cannot be in tenant {tenant}: route {} for {} is in tenant {}, and a host belongs to one tenant alone; change or remove that route first",
            r["id"].as_str().unwrap_or("?"),
            hosts_of(r).join(", "),
            r["tenant"].as_str().unwrap_or("?")
        )),
    }
}

/// Whether nothing of a route answers but a redirect to HTTPS or to `name`.
fn only_leads(route: &Value, name: &str) -> bool {
    route["action"]["type"] == "redirect_https"
        || topology::away(route).is_some_and(|(to, _)| is_origin(to, name))
}

/// Whether a URL is that of the site `name`, by HTTPS or not.
fn is_origin(url: &str, name: &str) -> bool {
    let rest = url
        .split_once("://")
        .filter(|(by, _)| *by == "http" || *by == "https");
    rest.is_some_and(|(_, rest)| rest == name)
}

/// The document `doc` with the domain added, or changed when the wizard made
/// it before: its routes are recognised by their ids and the name.
pub fn plan(doc: &Value, r: &Request) -> Result<Plan, String> {
    if !doc.is_object() {
        return Err("no configuration yet; apply one first".into());
    }
    let (mut canonical, mut alias) = names(&r.domain, r.canonical)?;
    // A site that is there under its other name keeps that as the main one,
    // unless another was asked for.
    let mut kept_main = false;
    if r.canonical == Canonical::Auto {
        // (A name below a domain gets no other one by itself, but may have
        // been set up with one.)
        let other = alias.clone().unwrap_or_else(|| twin(&canonical));
        if is_under(doc, &other, &canonical) {
            alias = Some(std::mem::replace(&mut canonical, other));
            kept_main = true;
        } else if route_of(doc, &canonical).is_some_and(|id| {
            let its = item(doc, "routes", &format!("{id}-alias"));
            its.is_some_and(|r| hosts_of(&r).contains(&other.as_str()))
        }) {
            alias = Some(other);
        }
    }
    let code = r.redirect_status;
    if ![301, 302, 307, 308].contains(&code) {
        return Err("the redirect status is 301, 302, 307 or 308".into());
    }
    let hosts: Vec<String> = std::iter::once(canonical.clone())
        .chain(alias.clone())
        .collect();
    // Another name may have the same letters: a-b.example and a.b.example.
    let new_id = || {
        let used: HashSet<&str> = strs_ids(&doc["routes"]).collect();
        let free = |id: &String| route_ids(id).iter().all(|id| !used.contains(id.as_str()));
        numbered(&format!("domain-{}", slug(&canonical))).find(free)
    };
    let id = route_of(doc, &canonical)
        .map(str::to_owned)
        .or_else(new_id)
        .unwrap_or_default();
    let ids = route_ids(&id);
    let old = item(doc, "routes", &id);
    // Where each of the three was.
    let was = route_ids(&id).map(|id| listeners_of(doc, &id));
    let elsewhere = given(&r.redirect_to).is_some();

    let before = doc;
    let mut doc = doc.clone();
    let mut notes = Vec::new();
    // What the domain needs besides its routes: said after them.
    let mut set_up = Vec::new();
    if kept_main {
        set_up.push(format!(
            "{canonical} stays the main name of this site, as it was set up"
        ));
    }
    if listeners(&doc, "http").is_empty() {
        return Err("the configuration has no plain HTTP listener; add one (port 80) first".into());
    }
    let places = match &old {
        None => Places::of_a_new_site(&mut doc, r.https, &mut set_up)?,
        Some(old) => {
            // (By HTTPS, one that leads elsewhere does by plain HTTP too.)
            let stays = elsewhere && r.https;
            Places::again(&mut doc, &canonical, old, r.https, stays, &mut set_up)?
        }
    };
    if r.https {
        let reached = |name: &String| {
            let mut all = list(&doc, "listeners").filter(|l| l["name"] == name.as_str());
            all.any(|l| address(l).is_none_or(|a| !a.ip().is_loopback()))
        };
        if !places.visited.iter().any(reached) {
            set_up.push(format!(
                "HTTPS listens on this machine's own address only ({}): nobody else reaches it unless something here passes it on",
                places.visited.join(", ")
            ));
        }
    }

    let served = served(&doc, r)?;
    // An upstream goes with the routes of its own tenant, and the domain stays
    // with its own.
    let of_upstream = |id: &str| {
        let mut all = list(before, "upstreams");
        all.find(|u| u["id"] == id)?["tenant"].as_str()
    };
    let asked = given(&r.tenant).or_else(|| match &served {
        Served::Upstream(id) => of_upstream(id),
        _ => None,
    });
    let stays_with = asked.or_else(|| old.as_ref()?["tenant"].as_str());
    let apart = match (&old, stays_with) {
        (Some(old), Some(tenant)) => Apart::of(before, old, &canonical, tenant),
        _ => Apart::default(),
    };
    let own = match &served {
        Served::Targets(all) => {
            let along = apart.along.iter().filter_map(|r| r["id"].as_str());
            let its: Vec<String> = (ids.iter().map(String::as_str))
                .chain(along)
                .map(str::to_owned)
                .collect();
            own_upstream(&doc, &ids, old.as_ref(), all, given(&r.tenant), &its)
        }
        _ => String::new(),
    };
    let (action, goes_to) = match &served {
        Served::Upstream(id) => (
            json!({"type": "forward", "upstream": id}),
            format!("upstream {id}"),
        ),
        Served::Targets(all) => (
            json!({"type": "forward", "upstream": own}),
            all.join(" and "),
        ),
        Served::Folder(folder) => (
            json!({"type": "static", "root": folder}),
            // (One that runs PHP goes on to: [`over`].)
            match &old {
                Some(old) if old["action"]["type"] == "php" => format!("the PHP site in {folder}"),
                _ => format!("the files in {folder}"),
            },
        ),
        Served::Elsewhere(url, Keep::Path) => (
            // (Its `redirect` answers before that.)
            json!({"type": "respond", "status": 404}),
            format!("{url}/…"),
        ),
        Served::Elsewhere(url, keep) => {
            let mut action = json!({"type": "redirect", "to": url, "status": code});
            if *keep == Keep::Query {
                action["keep_query"] = json!(true);
            }
            (action, url.clone())
        }
    };
    let until_now = (old.as_ref())
        .map(|old| leads_to(&doc, old))
        .filter(|before| *before != goes_to)
        .map(|before| format!(" (until now: {before})"))
        .unwrap_or_default();
    // One that is new is with whoever has the first site, but not the panel,
    // whose routes only owners may touch.
    let of_first = || {
        list(before, "routes")
            .chain(list(before, "upstreams"))
            .filter_map(|x| x["tenant"].as_str())
            .find(|t| *t != SYSTEM)
    };
    let tenant = stays_with
        .or_else(|| of_upstream(&own))
        .or_else(of_first)
        .unwrap_or("default")
        .to_owned();

    // Names already served by another route on the same listeners are a
    // conflict to resolve by hand, never overwritten. Those for some paths of
    // a site that is there stay beside it.
    let taken: Vec<&str> = list(before, "routes")
        .filter(|r| strs(&r["hosts"]).any(|h| hosts.iter().any(|n| n == h)))
        .filter(|r| !ids.iter().any(|id| r["id"] == id.as_str()))
        .filter(|r| old.is_none() || !is_for_some_paths(r))
        .map(|r| r["id"].as_str().unwrap_or(""))
        .collect();
    if !taken.is_empty() {
        let other = twin(&canonical);
        let way_on = if is_under(before, &other, &canonical) {
            let keeps = if other.starts_with("www.") {
                "www"
            } else {
                "apex"
            };
            format!(
                "this site was set up with {other} as its main name; plan it with that one (canonical {keeps}), or remove those first to change it"
            )
        } else {
            "change or remove those first".to_owned()
        };
        return Err(format!(
            "{} already served by route(s) {}; {way_on}",
            hosts.join(" / "),
            taken.join(", ")
        ));
    }

    let scheme = if r.https { "https" } else { "http" };
    let both = each_once(places.plain.iter().chain(&places.site));
    // (Every name in one hop, also from plain HTTP.)
    let site_on = if elsewhere { &both } else { &places.site };
    // The redirects stay where they are, and the one to HTTPS comes to where
    // the site was by plain HTTP. A new one goes where the site is, and one
    // that has no listener left is as good as new.
    let mut to_https = each_once(was[1].iter().chain(&was[0]));
    to_https.retain(|l| !is_https(&doc, l));
    if !was[1].iter().any(|l| to_https.contains(l)) {
        to_https.clone_from(&places.plain);
    }
    let mut aliased = Vec::new();
    if let Some(name) = &alias {
        // (One route has all names of a site that leads elsewhere.)
        let has = |id: &str| {
            item(&doc, "routes", id).is_some_and(|r| strs(&r["hosts"]).any(|h| h == name))
        };
        let on = ids.iter().zip(&was).filter(|(id, _)| has(id));
        aliased = places.along(&each_once(on.flat_map(|(_, on)| on)));
        aliased.retain(|l| r.https || !is_https(&doc, l));
        if aliased.is_empty() {
            aliased.clone_from(&both);
        }
    }
    if !r.https {
        to_https.clear();
    }
    if elsewhere {
        for on in [&mut to_https, &mut aliased] {
            on.retain(|l| !site_on.contains(l));
        }
    }
    if let Some(before) = old.as_ref().and_then(|r| r["tenant"].as_str())
        && before != tenant
    {
        set_up.push(format!(
            "{canonical} goes from tenant {before} to tenant {tenant}"
        ));
    }
    let mut comes_to = site_on.clone();
    comes_to.retain(|l| !was[0].contains(l));
    set_up.extend(outside_of(&doc, &canonical, &comes_to, &id));
    if !r.https && was[0].iter().any(|l| is_https(&doc, l)) {
        set_up.push(format!("{canonical} is not served by HTTPS any more"));
    }
    if let Served::Targets(targets) = &served {
        set_up.extend(lay_upstream(&mut doc, &own, &tenant, targets));
    }
    let by = |on: &[String]| match (
        on.iter().any(|l| is_https(&doc, l)),
        on.iter().all(|l| is_https(&doc, l)),
    ) {
        (true, true) => "https",
        (true, false) => "http(s)",
        (false, _) => "http",
    };
    let (site_by, alias_by) = (by(site_on), by(&aliased));
    let origin = format!("{scheme}://{canonical}");
    let mut site = Site {
        doc: &mut doc,
        id: &id,
        names: &hosts,
        tenant: &tenant,
        origin: &origin,
        before: old.as_ref().unwrap_or(&Value::Null),
        notes: &mut set_up,
    };
    let mut route = json!({"id": ids[0], "tenant": tenant, "hosts": [canonical],
                           "action": action});
    if let Served::Elsewhere(url, keep) = &served {
        // Every name in one hop, by one route.
        route["hosts"] = json!(hosts);
        if *keep == Keep::Path {
            route["middlewares"] = json!({"redirect": same_page(url, code)});
        }
        let all: Vec<String> = (hosts.iter())
            .map(|name| format!("{site_by}://{name}/…"))
            .collect();
        let rest = match keep {
            Keep::Path => "path and query kept",
            Keep::Query => "the query is kept, the path is not",
            Keep::None => "path and query are not kept",
        };
        notes.push(format!(
            "{} → {goes_to} ({code}, one hop, {rest}){until_now}",
            all.join(" and ")
        ));
    } else {
        if let Served::Folder(_) = served {
            // (The same for everyone: nothing for BREACH to guess, which is
            // why an application's answers do not have it.)
            route["middlewares"] = json!({"compress": true});
        }
        notes.push(format!("{scheme}://{canonical}/ → {goes_to}{until_now}"));
    }
    site.lay(route, site_on)?;
    // (Nobody comes by plain HTTP where nothing listens for it.)
    if to_https.is_empty() {
        site.remove(&ids[1]);
    } else {
        let route = json!({
            "id": ids[1], "tenant": tenant, "hosts": [canonical],
            "action": {"type": "redirect_https", "status": code},
        });
        site.lay(route, &to_https)?;
        notes.push(if elsewhere {
            aside(&ids[1], &to_https, &canonical)
        } else {
            format!("http://{canonical}/… → https://{canonical}/… ({code}, path and query kept)")
        });
    }
    match &alias {
        Some(a) if !aliased.is_empty() => {
            let route = json!({
                "id": ids[2], "tenant": tenant, "hosts": [a],
                "middlewares": {"redirect": same_page(&origin, code)},
                "action": action,
            });
            site.lay(route, &aliased)?;
            notes.push(if elsewhere {
                aside(&ids[2], &aliased, &canonical)
            } else {
                format!("{alias_by}://{a}/… → {origin}/… ({code}, one hop, path and query kept)")
            });
        }
        _ => site.remove(&ids[2]),
    }
    for route in &apart.along {
        site.take_along(route, !until_now.is_empty());
    }
    if let Served::Elsewhere(url, keep) = &served {
        // (Where each page leads to its own, the first that comes here.)
        let begins = item(&doc, "routes", &id).unwrap_or_default();
        let begins = begins["path_prefix"]
            .as_str()
            .filter(|_| *keep == Keep::Path);
        let first = format!("{url}{}", begins.unwrap_or_default());
        set_up.extend(goes_round(&doc, &first, &id, &hosts, &r.domain)?);
    }
    if let Some(old) = &old {
        set_up.extend(stays_beside(before, &doc, &id)?);
        one_tenant(&doc, &id, &canonical, &tenant)?;
        let moved = !until_now.is_empty();
        set_up.extend(apart.said(before, old, &canonical, &tenant, moved));
        set_up.extend(moves(&doc, &canonical, &ids, &was, r.https));
        set_up.extend(answers_again(&doc, old, &canonical));
        for name in [&canonical, &twin(&canonical)] {
            set_up.extend(losses(before, &doc, name, r.https));
        }
    }
    if let Some(left) = old.as_ref().and_then(|r| r["action"]["upstream"].as_str())
        && is_numbered(left, &ids[0])
        && !leads(&doc, left, &[])
        && item(&doc, "upstreams", left).is_some()
    {
        set_up.push(format!(
            "upstream {left} goes: nothing leads to it any more"
        ));
        put(&mut doc, "upstreams", left, None);
    }
    if r.https {
        if alias.is_none() {
            forget_twin(&mut doc, &id, &canonical);
        }
        certify(&mut doc, &id, &hosts, r.acme.as_ref(), &mut set_up)?;
    }
    notes.append(&mut set_up);
    Ok(Plan {
        document: doc,
        notes,
        names: hosts,
    })
}

/// What to say of a redirect of `name` that stays where the site is not.
fn aside(id: &str, on: &[String], name: &str) -> String {
    let on = on.join(" and ");
    format!("route {id} stays on listener {on}, where {name} itself is not")
}

/// What to say when a plan leaves a name of the site without a route on
/// listeners where it had one, or everywhere. (That it is not served by HTTPS
/// any more is said when that is turned off.)
fn losses(before: &Value, doc: &Value, name: &str, https: bool) -> Option<String> {
    let (had, has) = (routes_for(before, name), routes_for(doc, name));
    let mut wide = list(doc, "routes").flat_map(|r| strs(&r["hosts"]));
    if has.is_empty() && !wide.any(|h| covers(h, name)) {
        let gone: Vec<&str> = had.iter().filter_map(|r| r["id"].as_str()).collect();
        return (!gone.is_empty()).then(|| {
            format!(
                "{name}: not served any more (route {} goes)",
                gone.join(", ")
            )
        });
    }
    let is_on = |r: &Value, d: &Door| strs(&r["listeners"]).any(|l| l == d.name);
    let doors = Door::all(doc);
    let lost: Vec<&Door> = (doors.iter())
        .filter(|d| had.iter().any(|r| is_on(r, d)) && !has.iter().any(|r| is_on(r, d)))
        .filter(|d| https || d.protocol != "https")
        .collect();
    if lost.is_empty() {
        return None;
    }
    let mut there = (had.iter()).filter(|r| lost.iter().any(|d| is_on(r, d)));
    let why = if there.all(|r| r["action"]["type"] == "redirect_https") {
        ": only its redirect to HTTPS was there"
    } else {
        ""
    };
    Some(format!(
        "{name} has no route of its own on listener {} any more{why}",
        in_words(&lost)
    ))
}

/// The routes that have this very name among their hosts.
fn routes_for<'a>(doc: &'a Value, name: &str) -> Vec<&'a Value> {
    let all = list(doc, "routes");
    all.filter(|r| strs(&r["hosts"]).any(|h| h == name))
        .collect()
}

/// What to say of the listeners that the routes `ids` of a site came to with
/// a plan: each was on `was` before, and a new one is held against the site.
fn moves(
    doc: &Value,
    name: &str,
    ids: &[String; 3],
    was: &[Vec<String>; 3],
    https: bool,
) -> Vec<String> {
    let doors = Door::all(doc);
    let mut out = Vec::new();
    for (id, before) in ids.iter().zip(was) {
        let before = if before.is_empty() { &was[0] } else { before };
        let on = listeners_of(doc, id);
        let new: Vec<&Door> = (doors.iter())
            .filter(|d| on.contains(&d.name) && !before.contains(&d.name))
            .collect();
        if !new.is_empty() {
            let what = if *id == ids[0] {
                format!("{name} is served")
            } else {
                format!("route {id} is")
            };
            let new = in_words(&new);
            out.push(format!(
                "{what} on listener {new} now, where it was not before"
            ));
        }
    }
    // Said only where one may wonder: visitors come to another as well.
    let on = listeners_of(doc, &ids[0]);
    let (kind, usual) = if https { ("https", 443) } else { ("http", 80) };
    let mut visited = doors.iter().filter(|d| d.is(kind, usual));
    if out.is_empty() && on == was[0] && visited.any(|d| !on.contains(&d.name)) {
        let on = on.join(" and ");
        out.push(format!("{name} stays where it was, on listener {on} alone"));
    }
    out
}

/// What to say when the site `name`, whose route `old` led elsewhere, answers
/// itself again: on which of its listeners, as the redirect may have come to
/// more of them than the site was on before.
fn answers_again(doc: &Value, old: &Value, name: &str) -> Option<String> {
    let id = old["id"].as_str().unwrap_or_default();
    let on = answers_on(doc, id, name);
    let doors = Door::all(doc);
    let here: Vec<&Door> = (doors.iter())
        .filter(|d| on.contains(&d.name.as_str()))
        .filter(|d| strs(&old["listeners"]).any(|l| l == d.name))
        .collect();
    (is_elsewhere(old) && !here.is_empty()).then(|| {
        format!(
            "{name} answers itself now on listener {}, where it only led elsewhere before",
            in_words(&here)
        )
    })
}

/// The `redirect` that leads each page to the same one at `origin`.
fn same_page(origin: &str, code: u16) -> Value {
    json!({"to": origin, "permanent": matches!(code, 301 | 308), "status": code})
}

/// Whether nothing but the `redirect` of a route ever answers: the wizard
/// makes such routes for a domain that leads to another website.
fn leads_away(route: &Value) -> bool {
    route["action"]["type"] == "respond" && route["middlewares"]["redirect"]["to"].is_string()
}

/// The URL of another website as an operator gives it: a name alone is that
/// site over HTTPS, and a site its first page. Its host may be written like
/// the domain itself.
pub fn website(given: &str) -> Result<String, String> {
    let given = given.trim();
    let (scheme, rest) = match given.split_once("://") {
        // (What follows a `?` may be a URL as well.)
        Some((scheme, rest)) if !scheme.contains(['/', '?', '#', '.']) => {
            (scheme.to_ascii_lowercase(), rest)
        }
        _ => ("https".to_owned(), given),
    };
    let (site, page) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (host, port) = match site.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, format!(":{port}")),
        _ => (site, String::new()),
    };
    let host = if host.contains('@') || host.starts_with('[') {
        host.to_owned()
    } else {
        in_dns(host)
    };
    // One that nothing follows says nothing.
    let page = page.strip_suffix('#').unwrap_or(page);
    let page = match page.strip_suffix('?') {
        Some(path) if !path.contains(['?', '#']) => path,
        _ => page,
    };
    let page = if page.is_empty() { "/" } else { page };
    let url = format!("{scheme}://{host}{port}{page}");
    ployrix_gateway_config::check_redirect_url(&url).map_err(|why| {
        let shown = ployrix_gateway_config::without_credentials(given);
        // (A password with a / in it is taken for a part of the origin, which
        // the reason repeats.)
        let why = if given.contains('@') {
            "not the address of a website; write it without a user name or password"
        } else {
            &why
        };
        format!("redirect to {shown}: {why}")
    })?;
    Ok(url)
}

/// Refuses a site `id` that leads to `url` when its visitors would come back
/// from there again and again, in the document `doc` as it will be. A circle
/// that is there without this site is only said, and so is one that only some
/// visitors meet, or only if the other website is at this server too.
fn goes_round(
    doc: &Value,
    url: &str,
    id: &str,
    names: &[String],
    typed: &str,
) -> Result<Option<String>, String> {
    let ids = route_ids(id);
    let its = |r: &Value| ids.iter().any(|id| r["id"] == id.as_str()) || is_apart(r, id);
    let ways = circles::follow(doc, url, its, false);
    let host = in_dns(host_of(url));
    let url = &*ployrix_gateway_config::without_credentials(url);
    if ways.arrives {
        // (Rather by a route that is not of this plan.)
        let mut others = ways.round.iter().filter(|s| !ids.contains(&s.route));
        if let Some(step) = others.next().or(ways.round.first()) {
            return Ok(Some(format!(
                "some visitors would go round in circles: {step}"
            )));
        }
        let ways = circles::follow(doc, url, its, true);
        let mut by_any = ways.round.iter().filter(|s| !s.known);
        return Ok(by_any.next().map(|step| {
            let host = step.host();
            format!(
                "if {host} leads to this server too, visitors would go round in circles: {step}"
            )
        }));
    }
    let met = ways.met;
    let Some(circles::Met { host: back, route }) = met else {
        return Ok(Some(format!(
            "{host} leads its visitors round in circles already, and those of {} with them: change that one",
            names[0]
        )));
    };
    let of_the_site = names.contains(&back);
    Err(if back == host && of_the_site {
        // (Its other name may be a website somewhere else.)
        let other = typed_name(typed).ok().filter(|typed| *typed != host);
        let alone = other.map(|typed| {
            format!("; if {host} is at another server, plan {typed} alone (canonical none)")
        });
        format!(
            "redirect to {url}: that is the domain itself{}",
            alone.unwrap_or_default()
        )
    } else if back == host {
        format!(
            "redirect to {url}: route {route} is for {host} too, which would lead to itself; take that name off the route first"
        )
    } else if of_the_site {
        format!(
            "redirect to {url}: {host} leads to {back} itself, so visitors would go round in circles; change that one first"
        )
    } else {
        format!(
            "redirect to {url}: {host} leads to {back}, which route {route} is for too, so visitors would go round in circles; take that name off the route first"
        )
    })
}

/// What a request has serve its domain.
fn served(doc: &Value, r: &Request) -> Result<Served, String> {
    let place = (given(&r.upstream), given(&r.target), given(&r.redirect_to));
    if r.keep.is_some() && place.2.is_none() {
        return Err("keep goes with redirect_to".into());
    }
    match place {
        (Some(u), None, None) => {
            if !strs_ids(&doc["upstreams"]).any(|x| x == u) {
                return Err(format!("there is no upstream {u}"));
            }
            Ok(Served::Upstream(u.to_owned()))
        }
        (None, Some(t), None) => {
            if let Some(folder) = folder(t)? {
                return Ok(Served::Folder(folder));
            }
            let targets = targets(t)?;
            not_itself(doc, &targets)?;
            Ok(Served::Targets(targets))
        }
        (None, None, Some(url)) => {
            let url = website(url)?;
            let rest = url.split_once("://").map_or(&*url, |(_, rest)| rest);
            // The site itself, not one of its pages.
            let site = rest
                .strip_suffix('/')
                .filter(|site| !site.contains(['/', '?', '#']));
            let origin = site.map(|_| url.trim_end_matches('/').to_owned());
            match (r.keep, origin) {
                (None | Some(Keep::Path), Some(origin)) => {
                    Ok(Served::Elsewhere(origin, Keep::Path))
                }
                (Some(Keep::Path), None) => Err(format!(
                    "redirect to {}: that is one page, so no other can keep its path there; give the address of the website alone",
                    ployrix_gateway_config::without_credentials(&url)
                )),
                (keep, _) => Ok(Served::Elsewhere(url, keep.unwrap_or(Keep::None))),
            }
        }
        _ => Err("give one place for the domain to lead to: a target (host:port, or a folder), an existing upstream, or a URL to redirect to".into()),
    }
}

/// The host of a URL, without its port.
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
    host.trim_end_matches('.')
}

/// Where a route leads, in words.
fn leads_to(doc: &Value, route: &Value) -> String {
    let action = &route["action"];
    if leads_away(route)
        && let Some((to, _)) = topology::away(route)
    {
        return format!("{to}/…");
    }
    let text = |key: &str| action[key].as_str().unwrap_or("?");
    match text("type") {
        "forward" => {
            let id = text("upstream");
            let own = id
                .starts_with("domain-")
                .then(|| item(doc, "upstreams", id));
            let own = own.flatten().unwrap_or_default();
            let targets: Vec<&str> = list(&own, "targets")
                .filter_map(|t| t["address"].as_str())
                .collect();
            if targets.is_empty() {
                format!("upstream {id}")
            } else {
                targets.join(" and ")
            }
        }
        "static" => format!("the files in {}", text("root")),
        "php" => format!("the PHP site in {}", text("root")),
        "redirect" => text("to").to_owned(),
        "respond" => format!("status {} for everyone", action["status"]),
        other => other.replace('_', " "),
    }
}

/// Whether anything but the routes `besides` leads to the upstream `id`.
fn leads(doc: &Value, id: &str, besides: &[String]) -> bool {
    fn names(v: &Value, id: &str) -> bool {
        match v {
            Value::Object(o) => o
                .iter()
                .any(|(k, v)| (k == "upstream" || k == "fallback") && v == id || names(v, id)),
            Value::Array(all) => all.iter().any(|v| names(v, id)),
            _ => false,
        }
    }
    doc.as_object().into_iter().flatten().any(|(section, v)| {
        let Some(all) = v.as_array().filter(|_| section == "routes") else {
            return names(v, id);
        };
        all.iter()
            .filter(|r| !besides.iter().any(|own| r["id"] == own.as_str()))
            .any(|r| names(r, id))
    })
}

/// The id of the upstream for a site's own `targets`: that of an earlier run,
/// unless something else than `its` routes leads there too by now and it is to
/// change.
fn own_upstream(
    doc: &Value,
    ids: &[String; 3],
    old: Option<&Value>,
    targets: &[String],
    tenant: Option<&str>,
    its: &[String],
) -> String {
    let there: HashSet<&str> = strs_ids(&doc["upstreams"]).collect();
    let stays = |id: &str| {
        item(doc, "upstreams", id).is_some_and(|up| {
            let has = list(&up, "targets").map(|t| t["address"].as_str());
            has.eq(targets.iter().map(|t| Some(t.as_str())))
                && tenant.is_none_or(|tenant| up["tenant"] == tenant)
        })
    };
    let own = old
        .and_then(|r| r["action"]["upstream"].as_str())
        .filter(|id| is_numbered(id, &ids[0]));
    if let Some(id) = own.filter(|id| stays(id)) {
        return id.to_owned();
    }
    own.map(str::to_owned)
        .into_iter()
        .chain(numbered(&ids[0]))
        .find(|id| !there.contains(id.as_str()) || !leads(doc, id, its))
        .unwrap_or_default()
}

/// Gives the upstream `id` these targets, and makes it where it is not
/// there. All else stays, also of a target that it has already, but what
/// goes only with the `https://` that its targets had or have now. Says so.
fn lay_upstream(doc: &mut Value, id: &str, tenant: &str, targets: &[String]) -> Option<String> {
    let mut up = item(doc, "upstreams", id).unwrap_or_else(|| json!({"id": id}));
    let before = up["targets"].take();
    let target = |address: &String| {
        let mut old = before.as_array().into_iter().flatten();
        old.find(|t| t["address"] == address.as_str())
            .cloned()
            .unwrap_or_else(|| json!({"address": address}))
    };
    let by_tls = |address: &str| address.starts_with("https://");
    let mut old = before.as_array().into_iter().flatten();
    let was = old.any(|t| t["address"].as_str().is_some_and(by_tls));
    let mut gone = Vec::new();
    if was != targets.iter().any(|t| by_tls(t))
        && let Some(up) = up.as_object_mut()
    {
        for key in ["tls", "protocol"] {
            if up.remove(key).is_some() {
                gone.push(key);
            }
        }
    }
    up["tenant"] = json!(tenant);
    up["targets"] = targets.iter().map(target).collect();
    put(doc, "upstreams", id, Some(up));
    (!gone.is_empty()).then(|| {
        format!(
            "upstream {id} loses {}, which went with its earlier targets",
            gone.join(" and ")
        )
    })
}

/// Settings of a route that let only some requests come to it.
const NARROW: [&str; 6] = [
    "path_prefix",
    "path_exact",
    "path_regex",
    "methods",
    "headers",
    "query",
];

/// Settings of a route about who may come.
const ACCESS: [&str; 12] = [
    "ip_denylist",
    "ip_allowlist",
    "countries",
    "asn",
    "client_certificate",
    "basic_auth",
    "api_key",
    "jwt",
    "introspection",
    "oidc",
    "ldap",
    "forward_auth",
];

/// The middlewares set on a route that are not turned off.
fn middlewares(route: &Value) -> impl Iterator<Item = &str> {
    let mw = &route["middlewares"];
    let off: Vec<&str> = strs(&mw["disabled"]).collect();
    (mw.as_object().into_iter().flatten())
        .filter(|(_, v)| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
        .map(|(k, _)| k.as_str())
        .filter(move |k| !off.contains(k))
}

/// Takes the name of a middleware out of a list of them on a route, and with
/// the last one the list. Returns whether it was there.
fn unlist(route: &mut Value, list: &str, name: &str) -> bool {
    let Some(mw) = (route.get_mut("middlewares")).and_then(Value::as_object_mut) else {
        return false;
    };
    let Some(all) = mw.get_mut(list).and_then(Value::as_array_mut) else {
        return false;
    };
    let before = all.len();
    all.retain(|x| x != name);
    let was_there = all.len() < before;
    if all.is_empty() {
        mw.remove(list);
    }
    was_there
}

/// Takes a middleware off a route, and its name out of the lists of them.
fn take_off(route: &mut Value, name: &str) {
    for list in ["order", "disabled"] {
        unlist(route, list, name);
    }
    let Some(mw) = (route.get_mut("middlewares")).and_then(Value::as_object_mut) else {
        return;
    };
    mw.remove(name);
    if mw.is_empty()
        && let Some(route) = route.as_object_mut()
    {
        route.remove("middlewares");
    }
}

/// The routes of one site in a document.
struct Site<'a> {
    doc: &'a mut Value,
    /// Of the route that serves it.
    id: &'a str,
    names: &'a [String],
    tenant: &'a str,
    /// Where its other names lead.
    origin: &'a str,
    /// The route that served it before.
    before: &'a Value,
    notes: &'a mut Vec<String>,
}

impl Site<'_> {
    /// Adds a route on the listeners `on`, or lays it over the one of its
    /// id: that one keeps all that the wizard does not set.
    fn lay(&mut self, mut new: Value, on: &[String]) -> Result<(), String> {
        let id = new["id"].as_str().unwrap_or_default().to_owned();
        let Some(mut old) = item(self.doc, "routes", &id) else {
            new["listeners"] = json!(on);
            put(self.doc, "routes", &id, Some(new));
            return Ok(());
        };
        if !is_of(&old, self.names) {
            let theirs: Vec<&str> = strs(&old["hosts"]).collect();
            return Err(format!(
                "route {id} is there for {}: give it another id first",
                theirs.join(", ")
            ));
        }
        // (Those that it stays on in their order.)
        let before = listeners_of(self.doc, &id);
        let stays = before.iter().filter(|l| on.contains(l));
        let comes = on.iter().filter(|l| !before.contains(l));
        let on: Vec<&String> = stays.chain(comes).collect();
        let redirects = new["middlewares"]["redirect"].is_object();
        // One that is off would not lead on.
        if redirects && unlist(&mut old, "disabled", "redirect") {
            self.notes
                .push(format!("the redirect of route {id} is on again"));
        }
        // Where the domain led is not one of the things set on it. (Another
        // place to lead to has the turn of the one before.)
        let led_away = leads_away(&old);
        if led_away && !redirects {
            take_off(&mut old, "redirect");
        }
        let gone = make_fit(&id, &mut old, &new["action"])?;
        if !gone.is_empty() {
            self.notes.push(format!(
                "route {id} loses {}, which goes only with what it led to before",
                gone.join(", ")
            ));
        }
        let mut route = old.clone();
        route["tenant"] = new["tenant"].take();
        route["listeners"] = json!(on);
        let same = on.iter().copied().eq(&before);
        let (twin, others) = self.other_hosts(&old);
        let (more, apart) = if same {
            ([twin, others].concat(), Vec::new())
        } else {
            (twin, others)
        };
        if !more.is_empty() {
            self.notes
                .push(format!("route {id} keeps {} too", more.join(", ")));
        }
        route["hosts"] = strs(&new["hosts"]).chain(more).collect();
        if let Some(to) = new["middlewares"].get("redirect") {
            if let Some(own) = old["middlewares"]["redirect"]["to"].as_str()
                && to["to"] != own
                && !led_away
                && !self.leads_to_it(&old)
            {
                self.notes.push(format!(
                    "the redirect to {own} that was set on route {id} goes; set it again if the domain is to serve something itself later"
                ));
            }
            route["middlewares"]["redirect"] = to.clone();
        }
        let files = |r: &Value| matches!(r["action"]["type"].as_str(), Some("static" | "php"));
        if files(&old) != files(&new) {
            if new["middlewares"]["compress"] == true {
                route["middlewares"]["compress"] = json!(true);
            } else {
                take_off(&mut route, "compress");
            }
        }
        let fpm_root = &old["action"]["fpm_root"];
        route["action"] = over(&old["action"], new["action"].take());
        if route["action"]["root"] != old["action"]["root"]
            && let Some(fpm) = fpm_root.as_str().filter(|_| files(&route))
        {
            self.notes.push(format!(
                "fpm_root of route {id} is still {fpm}: PHP-FPM looks for the scripts there"
            ));
        }
        self.notes.extend(kept_settings(&id, &old, &new));
        self.set_apart(route.clone(), &apart, &before);
        put(self.doc, "routes", &id, Some(route));
        Ok(())
    }

    /// Whether the redirect of a route is the wizard's own, for the other
    /// name of the site.
    fn leads_to_it(&self, route: &Value) -> bool {
        let to = route["middlewares"]["redirect"]["to"].as_str();
        to.is_some_and(|to| is_origin(to, &self.names[0]))
    }

    /// The hosts of a route that this plan is not about: the other name of
    /// the site, and those that an operator added.
    fn other_hosts<'r>(&self, route: &'r Value) -> (Vec<&'r str>, Vec<&'r str>) {
        let twin = twin(&self.names[0]);
        strs(&route["hosts"])
            .filter(|h| !self.names.iter().any(|n| n == h))
            .partition(|h| *h == twin)
    }

    /// Leaves `hosts` on the listeners `on`, by a new route like `route`:
    /// their operator put them there, and not where the site comes to.
    fn set_apart(&mut self, mut route: Value, hosts: &[&str], on: &[String]) {
        if hosts.is_empty() {
            return;
        }
        let id = numbered(&format!("{}-more", self.id))
            .find(|id| item(self.doc, "routes", id).is_none())
            .unwrap_or_default();
        self.notes.push(format!(
            "{} {} on listener {}, by the new route {id}",
            hosts.join(", "),
            if hosts.len() > 1 { "stay" } else { "stays" },
            on.join(" and ")
        ));
        route["id"] = json!(id);
        route["hosts"] = json!(hosts);
        route["listeners"] = json!(on);
        put(self.doc, "routes", &id, Some(route));
    }

    /// A route that leads to the site, or serves what that served, as it is
    /// with the site that has been laid. One with an application of its own
    /// stays what its operator made it.
    fn led(&self, mut route: Value) -> Value {
        if route["action"]["type"] != "redirect_https" {
            let to_it = self.leads_to_it(&route);
            let answers = topology::away(&route).is_none();
            if answers && !to_it && route["action"] != self.before["action"] {
                return route;
            }
            let site = item(self.doc, "routes", self.id);
            route["action"] = site.map(|mut r| r["action"].take()).unwrap_or_default();
            if to_it {
                route["middlewares"]["redirect"]["to"] = json!(self.origin);
            }
        }
        route["tenant"] = json!(self.tenant);
        route
    }

    /// Has a route that was set apart from the site before go along with it,
    /// where it is. `moved`: the site leads to another place than before.
    fn take_along(&mut self, old: &Value, moved: bool) {
        let id = old["id"].as_str().unwrap_or_default();
        let serves = is_like(old, self.before);
        let mut route = if serves {
            item(self.doc, "routes", self.id).unwrap_or_default()
        } else {
            self.led(old.clone())
        };
        for key in ["id", "hosts", "listeners"] {
            route[key] = old[key].clone();
        }
        // (By the same upstream, with other targets, too.)
        if route == *old && !(serves && moved) {
            return;
        }
        let hosts = hosts_of(old);
        self.notes.push(format!(
            "{} {} along with {}, by route {id}",
            hosts.join(", "),
            if hosts.len() > 1 { "go" } else { "goes" },
            self.names[0]
        ));
        put(self.doc, "routes", id, Some(route));
    }

    /// Takes a route of the site away, and says what was set on it. The hosts
    /// that an operator added to it stay where it was.
    fn remove(&mut self, id: &str) {
        let Some(old) = item(self.doc, "routes", id).filter(|r| is_of(r, self.names)) else {
            return;
        };
        // (Its redirect is what the wizard made it for.)
        let set = settings(&old, &json!({"redirect": true}));
        if !set.is_empty() {
            self.notes.push(format!(
                "route {id} goes, and with it what was set on it: {}",
                set.join(", ")
            ));
        }
        let on = listeners_of(self.doc, id);
        put(self.doc, "routes", id, None);
        let (_, others) = self.other_hosts(&old);
        self.set_apart(self.led(old.clone()), &others, &on);
    }
}

/// Takes off a route what cannot be set beside the action `new`, and returns
/// what that was. What protects a site is not taken off without a word from
/// its operator: then the plan is refused.
fn make_fit(id: &str, route: &mut Value, new: &Value) -> Result<Vec<&'static str>, String> {
    let kind = new["type"].as_str().unwrap_or_default();
    let was = route["action"]["type"].as_str().unwrap_or_default();
    // (A site that runs PHP goes on to: [`over`].)
    if kind == was || was == "php" && kind == "static" {
        return Ok(Vec::new());
    }
    let is_on = route["waf"]["mode"].as_str().is_some_and(|m| m != "off");
    let mut guards: Vec<&str> = Vec::new();
    if is_on && kind != "forward" {
        guards.push("waf");
    }
    if !["forward", "php"].contains(&kind) {
        let asks = ["api_key", "jwt", "introspection", "oidc", "ldap"];
        guards.extend(
            asks.iter()
                .filter(|k| is_set(k, &route["middlewares"][**k])),
        );
    }
    if !guards.is_empty() {
        return Err(format!(
            "route {id} is protected by {}, which only an application can have: take it off the route first if the domain is to lead to something else",
            guards.join(" and ")
        ));
    }
    let mut gone = Vec::new();
    if kind != "forward"
        && let Some(route) = route.as_object_mut()
    {
        for key in ["retry", "mirror"] {
            if route.remove(key).is_some_and(|v| !v.is_null()) {
                gone.push(key);
            }
        }
    }
    for (key, with) in [
        ("cache", &["forward", "php"][..]),
        ("browser_cache", &["forward", "php", "static"]),
    ] {
        if !with.contains(&kind) && !route["middlewares"][key].is_null() {
            take_off(route, key);
            gone.push(key);
        }
    }
    Ok(gone)
}

/// The action `new` with what else is set on `old`, if they are of a kind. A
/// site that runs PHP in a folder goes on to.
fn over(old: &Value, mut new: Value) -> Value {
    let php = old["type"] == "php" && new["type"] == "static";
    // (A redirect is all of what was asked for: a query that is not to go
    // along must not.)
    if new["type"] == "redirect" || old["type"] != new["type"] && !php {
        return new;
    }
    let mut out = old.clone();
    for (k, v) in new.as_object_mut().into_iter().flatten() {
        if !php || k != "type" {
            out[k.as_str()] = v.take();
        }
    }
    out
}

/// Whether the field `k` of a route says more than when it is left out.
fn is_set(k: &str, v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => false,
        Value::Array(all) => !all.is_empty(),
        v => k != "path_prefix" || v != "/",
    }
}

/// What is set on a route besides where it is for and leads to, and besides
/// these middlewares.
fn settings<'a>(route: &'a Value, besides: &Value) -> Vec<&'a str> {
    let known = [
        "id",
        "tenant",
        "listeners",
        "hosts",
        "action",
        "middlewares",
    ];
    let others = (route.as_object().into_iter().flatten())
        .filter(|(k, v)| is_set(k, v))
        .map(|(k, _)| k.as_str())
        .filter(|k| !known.contains(k) && !NARROW.contains(k));
    middlewares(route)
        .filter(|k| *k != "compress" && besides.get(*k).is_none())
        .chain(others)
        .collect()
}

/// What stays on a route that is changed to `new`, for whoever reads the
/// plan.
fn kept_settings(id: &str, old: &Value, new: &Value) -> Vec<String> {
    let set = |k: &&str| is_set(k, &old[*k]);
    let mut out = Vec::new();
    let narrow: Vec<String> = (NARROW.iter().copied())
        .filter(set)
        .map(|k| format!("{k} {}", old[k]))
        .collect();
    if !narrow.is_empty() {
        out.push(format!(
            "route {id} still answers only some requests: {}",
            narrow.join(", ")
        ));
    }
    let settings = settings(old, &new["middlewares"]);
    if !settings.is_empty() {
        out.push(format!(
            "route {id} keeps what was set on it: {}",
            settings.join(", ")
        ));
    }
    out
}

/// A route for wildcards that asks something of its visitors.
pub(crate) struct Wide<'a> {
    pub(crate) id: &'a str,
    hosts: Vec<&'a str>,
    /// What it asks.
    pub(crate) rules: String,
}

impl<'a> Wide<'a> {
    /// Those of `doc` on one of the listeners `on`.
    pub(crate) fn all(doc: &'a Value, on: &[String]) -> Vec<Self> {
        list(doc, "routes")
            .filter(|r| strs(&r["listeners"]).any(|l| on.iter().any(|x| x == l)))
            .filter_map(|r| {
                let hosts: Vec<&str> = (strs(&r["hosts"]))
                    .filter(|h| *h == "*" || h.starts_with("*."))
                    .collect();
                let rules: Vec<&str> = middlewares(r).filter(|k| ACCESS.contains(k)).collect();
                (!hosts.is_empty() && !rules.is_empty()).then(|| Self {
                    id: r["id"].as_str().unwrap_or("?"),
                    hosts,
                    rules: rules.join(", "),
                })
            })
            .collect()
    }

    /// The wildcard under which it had the visitors of `name`.
    pub(crate) fn over(&self, name: &str) -> Option<&'a str> {
        let mut hosts = self.hosts.iter().copied();
        hosts.find(|h| *h == "*" || covers(h, name))
    }
}

/// What the routes for wildcards ask of visitors, who come to a route of
/// their own for `name` from now on.
fn outside_of(doc: &Value, name: &str, on: &[String], id: &str) -> Vec<String> {
    (Wide::all(doc, on).iter())
        .filter_map(|wide| {
            Some(format!(
                "{name} is not under the rules of route {} for {} any more ({}): set them on route {id} too if it needs them",
                wide.id,
                wide.over(name)?,
                wide.rules
            ))
        })
        .collect()
}

/// Has the gateway get a certificate for each of `hosts` that has none.
fn certify(
    doc: &mut Value,
    id: &str,
    hosts: &[String],
    new: Option<&NewAcme>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let mut certified = Certified::read(doc);
    let mut missing = Vec::new();
    for host in hosts {
        match certified.covering(host) {
            Some(name) => {
                notes.push(format!("certificate {name}, already there, covers {host}"));
            }
            None => missing.push(host),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    set_up_acme(doc, new, notes).map_err(|why| {
        let names: Vec<&str> = missing.iter().map(|h| h.as_str()).collect();
        let (names, need) = (
            names.join(" and "),
            if names.len() > 1 { "need" } else { "needs" },
        );
        format!("{names} {need} a certificate: {why}")
    })?;
    for host in missing {
        let serves = hosts.first() == Some(host);
        let base = if serves {
            id.to_owned()
        } else {
            format!("{id}-alias")
        };
        let like = certified.covering(&hosts[0]).map(str::to_owned);
        let name = certified.order(doc, &base, std::slice::from_ref(host), like.as_deref())?;
        notes.push(format!("certificate {name} (ACME) for {host}"));
    }
    Ok(())
}

/// The other one of `example.com` and `www.example.com`.
fn twin(name: &str) -> String {
    match name.strip_prefix("www.") {
        Some(bare) => bare.to_owned(),
        None => format!("www.{name}"),
    }
}

/// Takes the twin of a name that is served alone now out of the certificates
/// that earlier runs asked for: they would wait for it.
fn forget_twin(doc: &mut Value, id: &str, name: &str) {
    let twin = twin(name);
    if list(doc, "routes").any(|r| strs(&r["hosts"]).any(|h| h == twin)) {
        return;
    }
    let own = [id.to_owned(), format!("{id}-alias")];
    let entries = doc.get_mut("acme").and_then(|a| a.get_mut("certificates"));
    let Some(all) = entries.and_then(Value::as_array_mut) else {
        return;
    };
    all.retain_mut(|c| {
        if own.iter().any(|name| c["name"] == name.as_str())
            && let Some(hosts) = c["hosts"].as_array_mut()
        {
            hosts.retain(|h| h != twin.as_str());
            return !hosts.is_empty();
        }
        true
    });
}

fn strs_ids(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["id"].as_str())
}

/// A copy of the object with `id` in a list of `doc`.
fn item(doc: &Value, key: &str, id: &str) -> Option<Value> {
    list(doc, key).find(|x| x["id"] == id).cloned()
}

/// Replaces (or adds, or with `None` removes) the object with `id` in the
/// list `key` of `doc`, keeping the list's order.
fn put(doc: &mut Value, key: &str, id: &str, obj: Option<Value>) {
    if !doc[key].is_array() {
        doc[key] = json!([]);
    }
    let Some(list) = doc[key].as_array_mut() else {
        return;
    };
    match (list.iter().position(|x| x["id"] == id), obj) {
        (Some(i), Some(o)) => list[i] = o,
        (Some(i), None) => {
            list.remove(i);
        }
        (None, Some(o)) => list.push(o),
        (None, None) => {}
    }
}

/// Where a name leads, asked of the system's resolver.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Leads {
    Nowhere,
    /// Only to addresses that nobody outside can reach.
    Inside(IpAddr),
    Outside,
    /// No answer, or none in time.
    Unknown,
}

async fn look_up(name: &str, resolver: &Resolver) -> Leads {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
    let found = tokio::time::timeout(LIMIT, resolver.lookup(name.to_owned(), 80)).await;
    match found {
        Ok(Ok(all)) => match all.as_slice() {
            [] => Leads::Nowhere,
            [first, ..] if is_inside(*first) => Leads::Inside(*first),
            _ => Leads::Outside,
        },
        Ok(Err(e)) if is_no_name(&e) => Leads::Nowhere,
        _ => Leads::Unknown,
    }
}

/// Whether a lookup failed because DNS does not have the name, and not for
/// want of an answer. The standard library passes on the system's words.
fn is_no_name(e: &std::io::Error) -> bool {
    /// Of glibc, macOS and musl.
    const SAID: [&str; 6] = [
        "Name or service not known",
        "No address associated with hostname",
        "nodename nor servname provided, or not known",
        "No address associated with nodename",
        "Name does not resolve",
        "Name has no usable address",
    ];
    let text = e.to_string();
    e.kind() == std::io::ErrorKind::NotFound || SAID.iter().any(|said| text.contains(said))
}

/// What DNS says about a domain that gets a certificate: whoever issues it
/// looks its names up, and gives none for one that is not there.
#[derive(Debug)]
pub struct Dns {
    names: Vec<(String, Leads)>,
}

impl Dns {
    pub async fn ask(r: &Request, resolver: &Resolver) -> Result<Self, String> {
        let (canonical, alias) = names(&r.domain, r.canonical)?;
        let asked = std::iter::once(canonical)
            .chain(alias)
            .map(|name| async move {
                let leads = look_up(&name, resolver).await;
                (name, leads)
            });
        let names = futures::future::join_all(asked).await;
        Ok(Self { names })
    }

    /// Leaves the twin of the name that was given out of the request when
    /// DNS does not have it: nobody can visit it, and its certificate would
    /// wait. Says so. One that was asked for stays, and so does one that
    /// `doc`, the running document, has already.
    pub fn without_missing_twin(&mut self, r: &mut Request, doc: &Value) -> Option<String> {
        let [(name, here), (twin, Leads::Nowhere)] = self.names.as_slice() else {
            return None;
        };
        if r.canonical != Canonical::Auto
            || !matches!(here, Leads::Inside(_) | Leads::Outside)
            || list(doc, "routes").any(|r| strs(&r["hosts"]).any(|h| h == twin))
        {
            return None;
        }
        let said = format!("{twin} has no address in DNS, so only {name} is set up");
        r.canonical = Canonical::None;
        self.names.truncate(1);
        Some(said)
    }

    /// What has to change in DNS before `doc` works; null for a domain that
    /// needs no certificate. `whole`: also which
    /// address inside a name leads to, which only an owner is told.
    pub fn warnings(&self, doc: &Value, whole: bool) -> Vec<String> {
        // An authority of one's own may well reach private addresses.
        let public_authority = doc["acme"]["directory_url"]
            .as_str()
            .is_some_and(|url| url.contains(".letsencrypt.org/"));
        let who = if doc.is_null() {
            "visitors do not find it"
        } else {
            "neither visitors nor the certificate's issuer find it"
        };
        let warning = |(name, leads): &(String, Leads)| match leads {
            Leads::Nowhere => Some(format!(
                "{name} has no address in DNS yet: add an A (or AAAA) record with this server's public address. Until then {who}"
            )),
            Leads::Unknown => Some(format!(
                "DNS gave no answer about {name}: whether it leads to this server could not be seen"
            )),
            Leads::Inside(ip) if public_authority => {
                let to = if whole {
                    ip.to_string()
                } else {
                    "an address inside a private network".to_owned()
                };
                Some(format!(
                    "{name} leads to {to}, as this server sees it: Let's Encrypt reaches public addresses only"
                ))
            }
            _ => None,
        };
        self.names.iter().filter_map(warning).collect()
    }
}

/// What is known of the certificates of a domain's names. The web panel has
/// the same rules and words (`lib/domains.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    Ready {
        /// Whoever issued them found every name at this server.
        proven: bool,
        /// What browsers hold against them, as sentences.
        distrusted: Vec<String>,
    },
    /// These names have none yet.
    Waiting(Vec<String>),
    /// These names have none that can be used, and why.
    Failing {
        names: Vec<String>,
        why: String,
        /// It comes from a file: the gateway does not get another one by
        /// itself.
        file: bool,
    },
}

/// What keeps a certificate that is there from serving `name`.
fn fault(c: &Value, name: &str, now: u64) -> Option<String> {
    let read = &c["certificate"];
    let id = c["name"].as_str().unwrap_or("?");
    // A gateway without automatic certificates does not look into the files.
    if !read.is_object() {
        return c["problem"].as_str().map(str::to_owned);
    }
    let day = |t: u64| i64::try_from(t).map_or_else(|_| t.to_string(), crate::cli::utc) + " UTC";
    match (
        read["not_after_unix"].as_u64(),
        read["not_before_unix"].as_u64(),
    ) {
        (Some(end), _) if end <= now => Some(format!("certificate {id} expired on {}", day(end))),
        (_, Some(start)) if start > now => Some(format!(
            "certificate {id} is not valid before {}",
            day(start)
        )),
        _ if strs(&read["names"]).any(|n| is_for(n, name)) => None,
        _ => Some(format!("certificate {id} does not name {name}")),
    }
}

/// [`covers`] for names as they are written in a certificate.
fn is_for(pattern: &str, name: &str) -> bool {
    covers(&pattern.to_ascii_lowercase(), &name.to_ascii_lowercase())
}

/// The certificates of `GET /certificates` for `name`, in the order in which
/// the gateway takes them: one for exactly this name comes before a wildcard,
/// also when it is over.
fn certificates_of<'a>(inventory: &'a Value, name: &str) -> Vec<&'a Value> {
    let all = || inventory.as_array().into_iter().flatten();
    let own = |c: &&Value| strs(&c["hosts"]).any(|h| h.eq_ignore_ascii_case(name));
    let wild = |c: &&Value| !own(c) && strs(&c["hosts"]).any(|h| is_for(h, name));
    all().filter(own).chain(all().filter(wild)).collect()
}

/// The one of `mine` that visitors of `name` get. One that the gateway still
/// has to get serves nobody.
fn served_with<'a>(mine: &[&'a Value], name: &str) -> Option<&'a Value> {
    let is_there = |c: &&&Value| {
        c["source"] == "file" || strs(&c["certificate"]["names"]).any(|n| is_for(n, name))
    };
    mine.iter().find(is_there).copied()
}

/// Why browsers do not trust a certificate, as far as it shows.
fn distrust(c: &Value) -> Option<&'static str> {
    let issuer = c["certificate"]["issuer"].as_str().unwrap_or_default();
    // (The issuer's name tells it of one from a file, too.)
    if c["acme_directory"] == LETS_ENCRYPT_STAGING || issuer.contains("(STAGING)") {
        return Some("it is a test certificate");
    }
    (c["certificate"]["self_signed"] == true).then_some("it is self-signed")
}

/// [`Readiness`] of `names` by the certificates of `GET /certificates`. `doc`
/// is the configuration, which says how the issuers look at a name.
pub fn readiness(names: &[String], inventory: &Value, now: u64, doc: &Value) -> Readiness {
    let by_dns = |id: &Value| {
        list(&doc["acme"], "certificates").any(|c| c["name"] == *id && c["challenge"] == "dns-01")
    };
    let mut waiting = Vec::new();
    let mut failing: Vec<(&String, String, bool)> = Vec::new();
    let mut distrusted: Vec<(&str, Vec<&str>)> = Vec::new();
    let mut proven = true;
    for name in names {
        let mine = certificates_of(inventory, name);
        if let Some(c) = served_with(&mine, name)
            && fault(c, name, now).is_none()
        {
            let why = distrust(c);
            let file = c["source"] == "file";
            // A test certificate that is about to be replaced is not the one
            // that is waited for.
            if why.is_none() || file || c["acme_state"] == "valid" {
                if let Some(why) = why {
                    match distrusted.iter_mut().find(|(w, _)| *w == why) {
                        Some((_, of)) => of.push(name),
                        None => distrusted.push((why, vec![name])),
                    }
                }
                // A file does not say where a name leads, and neither does a
                // proof by a record in DNS.
                proven &= c["source"] == "acme" && !by_dns(&c["name"]);
                continue;
            }
        }
        match mine.first() {
            Some(c) if c["source"] == "file" => {
                failing.push((name, fault(c, name, now).unwrap_or_default(), true));
            }
            Some(c) if c["acme_state"] == "failing" => {
                let why = c["last_error"].as_str();
                let why = why.unwrap_or("the certificate was refused").to_owned();
                failing.push((name, why, false));
            }
            _ => waiting.push(name.clone()),
        }
    }
    // One from a file first: nothing but a person puts that right.
    let file = failing.iter().any(|(_, _, file)| *file);
    failing.retain(|(_, _, f)| *f == file);
    if let Some((_, first, _)) = failing.first() {
        let why = if failing.iter().all(|(_, why, _)| why == first) {
            first.clone()
        } else {
            let each: Vec<String> = (failing.iter())
                .map(|(name, why, _)| format!("{name}: {why}"))
                .collect();
            each.join("; ")
        };
        let names = failing.iter().map(|(name, ..)| (*name).clone()).collect();
        return Readiness::Failing { names, why, file };
    }
    if !waiting.is_empty() {
        return Readiness::Waiting(waiting);
    }
    let said = |(why, of): &(&str, Vec<&str>)| {
        format!(
            "Browsers do not trust the certificate for {}: {why}",
            of.join(" and ")
        )
    };
    Readiness::Ready {
        proven,
        distrusted: distrusted.iter().map(said).collect(),
    }
}

/// What the certificates that a plan found there already lack, by those of
/// `GET /certificates`: that one is over, for one.
pub fn faults_of_certificates(names: &[String], inventory: &Value, now: u64) -> Vec<String> {
    let of = |name: &String| {
        let c = served_with(&certificates_of(inventory, name), name)?;
        let why = fault(c, name, now)?;
        Some(format!(
            "{name} is served with a certificate that visitors cannot use: {why}"
        ))
    };
    names.iter().filter_map(of).collect()
}

/// What may keep visitors from a domain that was added, besides a certificate
/// that is not there. `plan` is the answer to `POST /domains/plan`.
pub fn in_the_way(plan: &Value, now: &Readiness) -> Vec<String> {
    let mut out = Vec::new();
    if plan["local_only"] == true {
        let what = if is_by_https(plan) {
            "HTTPS"
        } else {
            "Plain HTTP"
        };
        out.push(format!(
            "{what} listens on this machine's own address only: nobody else reaches it unless something here passes it on"
        ));
    }
    if let Readiness::Ready { distrusted, .. } = now {
        out.extend(distrusted.iter().cloned());
    }
    out.extend(strs(&plan["warnings"]).map(str::to_owned));
    out
}

fn is_by_https(plan: &Value) -> bool {
    let url = plan["url"].as_str();
    url.is_some_and(|url| url.starts_with("https:"))
}

/// What is true of a domain that the gateway serves. That it can be visited
/// is said only where the issuer of its certificates found it at this server
/// and nothing is [`in_the_way`].
pub fn served_line(plan: &Value, now: &Readiness, doubts: &[String]) -> String {
    let names: Vec<&str> = strs(&plan["names"]).collect();
    let all = names.join(" and ");
    if !is_by_https(plan) {
        return format!("The gateway serves {all} now.");
    }
    if matches!(now, Readiness::Ready { proven: true, .. }) && doubts.is_empty() {
        let have = if names.len() == 1 { "has" } else { "have" };
        return format!("{all} {have} a certificate and can be visited.");
    }
    format!("The gateway serves {all} now, with a certificate.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
            ],
            "acme": {"directory_url": "https://acme.test/dir", "agree_to_terms": true,
                     "storage_dir": "/var/lib/g/acme", "certificates": []},
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:8080"}]}],
            "routes": [{"id": "other", "tenant": "t", "listeners": ["web"], "hosts": ["other.test"],
                        "action": {"type": "forward", "upstream": "app"}}]
        })
    }

    fn req(canonical: Canonical) -> Request {
        Request {
            domain: "Example.com.".into(),
            canonical,
            https: true,
            redirect_status: 308,
            upstream: Some("app".into()),
            target: None,
            redirect_to: None,
            keep: None,
            tenant: None,
            acme: None,
        }
    }

    /// What the installer leaves without a host name for the panel: plain
    /// HTTP, and nothing behind it.
    fn new_installation() -> Value {
        json!({"version": 1, "listeners": [
            {"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]})
    }

    fn first_site(domain: &str, target: &str) -> Request {
        Request {
            domain: domain.into(),
            canonical: Canonical::Auto,
            https: true,
            redirect_status: 308,
            upstream: None,
            target: Some(target.into()),
            redirect_to: None,
            keep: None,
            tenant: None,
            acme: Some(NewAcme {
                agree_to_terms: true,
                ..Default::default()
            }),
        }
    }

    fn route<'a>(d: &'a Value, id: &str) -> &'a Value {
        d["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("route {id}"))
    }

    fn validates(d: &Value) {
        ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{e}\n{d:#}"));
    }

    #[test]
    fn a_folder_is_a_site_too() {
        let mut r = first_site("docs.example", " /srv/www/my docs/ ");
        let p = plan(&doc(), &r).expect("a plan");
        let site = route(&p.document, "domain-docs-example");
        let files = json!({"type": "static", "root": "/srv/www/my docs"});
        assert_eq!(site["action"], files);
        assert_eq!(site["middlewares"], json!({"compress": true}));
        let alias = route(&p.document, "domain-docs-example-alias");
        assert_eq!(alias["action"], files);
        assert!(p.notes[0].ends_with("/ → the files in /srv/www/my docs"));
        assert!(
            !strs_ids(&p.document["upstreams"]).any(|id| id == "domain-docs-example"),
            "no upstream without targets"
        );
        validates(&p.document);

        // It stays with its owner when it moves from an application.
        r.target = Some("10.0.0.9:80".into());
        r.tenant = Some("shop".into());
        let before = plan(&doc(), &r).expect("a plan").document;
        r.tenant = None;
        r.target = Some("/srv/www".into());
        let after = plan(&before, &r).expect("a plan").document;
        assert_eq!(route(&after, "domain-docs-example")["tenant"], "shop");

        for (given, why) in [
            ("/", "whole file system"),
            ("//", "whole file system"),
            ("./public", "whole path"),
            ("../public", "whole path"),
            ("~/public", "whole path"),
            (".", "whole path"),
        ] {
            r.target = Some(given.into());
            let e = plan(&doc(), &r).expect_err(given);
            assert!(e.contains(why), "{given}: {e}");
        }
        r.target = Some("/srv/www".into());
        let note = in_a_container(&r).expect("a note");
        assert!(note.contains("-v /srv/www:/srv/www:ro"), "{note}");
    }

    #[test]
    fn a_name_is_ready_with_a_certificate_of_its_own() {
        let names = |n: &[&str]| n.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let cert = |hosts: &[&str], held: &[&str], until: u64| {
            json!({"hosts": hosts, "acme_state": "valid",
                   "certificate": {"names": held, "not_after_unix": until}})
        };
        let ask = |n: &[&str], certs: Value| readiness(&names(n), &certs, 100, &json!({}));
        let is_ready = |r: Readiness| matches!(r, Readiness::Ready { .. });
        let waits = |n: &[&str]| Readiness::Waiting(names(n));
        let (shop, www) = ("shop.example", "www.shop.example");
        let both = [shop, www];
        assert!(is_ready(ask(&both, json!([cert(&both, &both, 101)]))));
        // The names without one are told: one for less names, or none.
        for (c, without) in [
            (cert(&[shop], &[shop], 101), &[www][..]),
            (cert(&both, &both, 100), &both),
            (cert(&both, &[www], 101), &[shop]),
        ] {
            assert_eq!(ask(&both, json!([c])), waits(without));
        }
        assert_eq!(ask(&both, json!([])), waits(&both));
        // A wildcard covers one label, as in a browser.
        let star = || json!([cert(&["*.shop.example"], &["*.shop.example"], 101)]);
        assert!(is_ready(ask(&[www], star())));
        assert_eq!(ask(&[shop], star()), waits(&[shop]));
        let deep = ["a.b.shop.example"];
        assert_eq!(ask(&deep, star()), waits(&deep));
        // The gateway serves the one for the exact name, also when it is over.
        let mut both_kinds = star();
        let mut own = cert(&[www], &[www], 100);
        own["source"] = json!("file");
        own["name"] = json!("own");
        both_kinds.as_array_mut().unwrap().push(own);
        let Readiness::Failing {
            names: of,
            why,
            file,
        } = ask(&both, both_kinds)
        else {
            panic!("the expired one is served")
        };
        assert_eq!((of, file), (names(&[www]), true));
        assert_eq!(why, "certificate own expired on 1970-01-01 00:01 UTC");
        // A file that names something else, or cannot be read.
        let mut c = cert(&[shop], &["other.example"], 101);
        c["source"] = json!("file");
        assert!(matches!(
            ask(&[shop], json!([c])),
            Readiness::Failing { file: true, .. }
        ));
        // A renewal that fails does not matter while the old one is good.
        let mut c = cert(&both, &both, 101);
        c["acme_state"] = json!("failing");
        assert!(is_ready(ask(&both, json!([c]))));
        c["certificate"] = Value::Null;
        c["last_error"] = json!("NXDOMAIN");
        let failing = Readiness::Failing {
            names: names(&both),
            why: "NXDOMAIN".into(),
            file: false,
        };
        assert_eq!(ask(&both, json!([c])), failing);
    }

    #[test]
    fn that_a_site_can_be_visited_is_said_only_when_it_was_seen() {
        let names = vec!["shop.example".to_owned()];
        let mut plan = json!({"url": "https://shop.example/", "names": names,
                              "warnings": [], "local_only": false});
        let by = |source: &str, more: Value| {
            let mut c = json!({"name": "shop", "hosts": names, "source": source,
                "acme_state": "valid",
                "certificate": {"names": names, "not_after_unix": 101, "issuer": "CN=R1"}});
            for (k, v) in more.as_object().unwrap() {
                c[k] = v.clone();
            }
            json!([c])
        };
        let line = |plan: &Value, certs: &Value, doc: &Value| {
            let now = readiness(&names, certs, 100, doc);
            let doubts = in_the_way(plan, &now);
            (served_line(plan, &now, &doubts), doubts)
        };
        let seen = "shop.example has a certificate and can be visited.";
        let served = "The gateway serves shop.example now, with a certificate.";
        let acme = by("acme", json!({}));
        assert_eq!(line(&plan, &acme, &json!({})), (seen.into(), vec![]));
        // From a file, by DNS, or for tests nobody looked.
        assert_eq!(line(&plan, &by("file", json!({})), &json!({})).0, served);
        let dns = json!({"acme": {"certificates": [{"name": "shop", "challenge": "dns-01"}]}});
        assert_eq!(line(&plan, &acme, &dns).0, served);
        let staging = by("acme", json!({"acme_directory": LETS_ENCRYPT_STAGING}));
        let (said, doubts) = line(&plan, &staging, &json!({}));
        assert_eq!(said, served);
        assert_eq!(
            doubts,
            ["Browsers do not trust the certificate for shop.example: it is a test certificate"]
        );
        // Nor where the plan warned.
        plan["warnings"] = json!(["shop.example has no address in DNS yet"]);
        assert_eq!(line(&plan, &acme, &json!({})).0, served);
        plan["warnings"] = json!([]);
        plan["local_only"] = json!(true);
        assert_eq!(line(&plan, &acme, &json!({})).0, served);
        plan["url"] = json!("http://shop.example/");
        let (said, doubts) = line(&plan, &json!([]), &json!({}));
        assert_eq!(said, "The gateway serves shop.example now.");
        assert!(doubts[0].starts_with("Plain HTTP listens"), "{doubts:?}");
    }

    #[test]
    fn www_canonical_with_https_is_one_hop_from_every_other_url() {
        let p = plan(&doc(), &req(Canonical::Www)).unwrap();
        let d = &p.document;
        validates(d);
        let main = route(d, "domain-www-example-com");
        assert_eq!(main["hosts"], json!(["www.example.com"]));
        assert_eq!(main["listeners"], json!(["websecure"]));
        let up = route(d, "domain-www-example-com-to-https");
        assert_eq!(up["listeners"], json!(["web"]));
        assert_eq!(
            up["action"],
            json!({"type": "redirect_https", "status": 308})
        );
        let alias = route(d, "domain-www-example-com-alias");
        assert_eq!(alias["hosts"], json!(["example.com"]));
        assert_eq!(alias["listeners"], json!(["web", "websecure"]));
        // The destination is the configured canonical origin; the data plane
        // appends the request's path and query.
        assert_eq!(
            alias["middlewares"]["redirect"],
            json!({"to": "https://www.example.com", "permanent": true, "status": 308})
        );
        // One for each: a name that DNS does not have yet holds up no other.
        assert_eq!(
            d["acme"]["certificates"],
            json!([{"name": "domain-www-example-com", "hosts": ["www.example.com"]},
                   {"name": "domain-www-example-com-alias", "hosts": ["example.com"]}])
        );
        assert!(
            p.notes.iter().any(|n| n.contains("(308, one hop")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn apex_canonical_and_temporary_status() {
        let mut r = req(Canonical::Apex);
        r.domain = "www.example.com".into();
        r.redirect_status = 302;
        let p = plan(&doc(), &r).unwrap();
        validates(&p.document);
        let alias = route(&p.document, "domain-example-com-alias");
        assert_eq!(alias["hosts"], json!(["www.example.com"]));
        assert_eq!(alias["middlewares"]["redirect"]["permanent"], false);
        assert_eq!(alias["middlewares"]["redirect"]["status"], 302);
    }

    #[test]
    fn plain_http_without_alias_and_a_new_upstream() {
        let mut r = req(Canonical::None);
        r.domain = "api.example.com".into();
        r.https = false;
        r.upstream = None;
        r.target = Some("10.0.0.5:9000".into());
        // A plain HTTP gateway: no HTTPS listener, no ACME.
        let mut base = doc();
        base.as_object_mut().unwrap().remove("acme");
        base["listeners"].as_array_mut().unwrap().pop();
        let p = plan(&base, &r).unwrap();
        validates(&p.document);
        let d = &p.document;
        assert_eq!(
            route(d, "domain-api-example-com")["listeners"],
            json!(["web"])
        );
        assert_eq!(
            d["routes"].as_array().unwrap().len(),
            2,
            "no redirect routes"
        );
        assert_eq!(d["upstreams"][1]["targets"][0]["address"], "10.0.0.5:9000");
        assert!(d.get("acme").is_none());
    }

    #[test]
    fn running_it_again_changes_its_own_objects_only() {
        let once = plan(&doc(), &req(Canonical::Www)).unwrap().document;
        let mut r = req(Canonical::Www);
        r.https = false;
        let twice = plan(&once, &r).unwrap().document;
        validates(&twice);
        let ids: Vec<&str> = twice["routes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "other",
                "domain-www-example-com",
                "domain-www-example-com-alias"
            ]
        );
        let again = plan(&once, &req(Canonical::Www)).unwrap().document;
        assert_eq!(again, once, "the same request changes nothing");
    }

    /// A site from the wizard, and what its owner has set on it since.
    fn a_site_in_use() -> Value {
        let mut r = first_site("shop.example", "10.0.0.5:80, 10.0.0.6:80");
        r.tenant = Some("shop".into());
        let mut d = plan(&doc(), &r).unwrap().document;
        let own = d["upstreams"][1].as_object_mut().unwrap();
        own["targets"][1]["weight"] = json!(3);
        own.insert("health_check".into(), json!({"path": "/up"}));
        for r in d["routes"].as_array_mut().unwrap() {
            if r["id"] == "domain-shop-example" {
                r["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"],
                                          "rate_limit": {"average": 5, "burst": 9}});
                r["limits"] = json!({"max_request_body_bytes": 4096});
                r["action"]["rewrite"] = json!({"type": "replace_prefix", "with": "/"});
                r["path_prefix"] = json!("/shop");
            }
        }
        validates(&d);
        d
    }

    #[test]
    fn what_was_set_on_a_site_stays_when_it_is_planned_again() {
        let there = a_site_in_use();
        // The same command again changes nothing at all.
        let same = first_site("shop.example", "10.0.0.5:80, 10.0.0.6:80");
        let p = plan(&there, &same).unwrap();
        assert_eq!(p.document, there);
        let said = |p: &Plan, what: &str| p.notes.iter().any(|n| n.contains(what));
        assert!(
            said(
                &p,
                "keeps what was set on it: ip_allowlist, rate_limit, limits"
            ),
            "{:?}",
            p.notes
        );
        assert!(said(
            &p,
            r#"answers only some requests: path_prefix "/shop""#
        ));
        assert!(!said(&p, "until now"));

        // Another place: the rules about who may come and all else stay.
        let p = plan(
            &there,
            &first_site("shop.example", "10.0.0.6:80, 10.0.0.7:80"),
        )
        .unwrap();
        validates(&p.document);
        let mut expected = there.clone();
        expected["upstreams"][1]["targets"] = json!([{"address": "10.0.0.6:80", "weight": 3},
                                                     {"address": "10.0.0.7:80"}]);
        assert_eq!(p.document, expected);
        assert!(said(&p, "(until now: 10.0.0.5:80 and 10.0.0.6:80)"));

        // Files instead: the rules stay, and the upstream that nothing leads
        // to any more goes.
        let p = plan(&there, &first_site("shop.example", "/srv/shop")).unwrap();
        validates(&p.document);
        let site = route(&p.document, "domain-shop-example");
        assert_eq!(
            site["action"],
            json!({"type": "static", "root": "/srv/shop"})
        );
        assert_eq!(
            site["middlewares"],
            json!({"ip_allowlist": ["10.0.0.0/8"], "rate_limit": {"average": 5, "burst": 9},
                   "compress": true})
        );
        assert_eq!(site["tenant"], "shop");
        assert_eq!(p.document["upstreams"], doc()["upstreams"]);
        assert!(said(&p, "upstream domain-shop-example goes"));
        // And back: what files have by default goes with them.
        let p = plan(&p.document, &same).unwrap();
        let site = route(&p.document, "domain-shop-example");
        assert!(site["middlewares"].get("compress").is_none());
        assert!(said(&p, "(until now: the files in /srv/shop)"));

        // Names that were added by hand stay, and PHP does.
        let mut more = there.clone();
        for r in more["routes"].as_array_mut().unwrap() {
            if r["id"] == "domain-shop-example" {
                r["hosts"] = json!(["shop.example", "store.example"]);
                r["action"] = json!({"type": "php", "root": "/srv/old", "index": ["index.php"],
                                     "fpm": "unix:/run/php.sock", "fpm_root": "/var/www"});
            }
        }
        let p = plan(&more, &first_site("shop.example", "/srv/new")).unwrap();
        validates(&p.document);
        let site = route(&p.document, "domain-shop-example");
        assert_eq!(site["hosts"], json!(["shop.example", "store.example"]));
        assert_eq!(
            site["action"],
            json!({"type": "php", "root": "/srv/new", "index": ["index.php"],
                   "fpm": "unix:/run/php.sock", "fpm_root": "/var/www"})
        );
        assert!(said(&p, "keeps store.example too"));
        assert!(said(&p, "fpm_root of route domain-shop-example is still"));
    }

    #[test]
    fn an_upstream_that_others_use_is_not_changed_for_a_site() {
        let mut there = a_site_in_use();
        there["routes"].as_array_mut().unwrap().push(json!({
            "id": "api", "tenant": "shop", "listeners": ["web"], "hosts": ["api.example"],
            "action": {"type": "forward", "upstream": "domain-shop-example"}}));
        validates(&there);
        let new = first_site("shop.example", "10.0.0.9:80");
        let p = plan(&there, &new).unwrap();
        validates(&p.document);
        assert_eq!(p.document["upstreams"][1], there["upstreams"][1]);
        let site = route(&p.document, "domain-shop-example");
        assert_eq!(site["action"]["upstream"], "domain-shop-example-2");
        assert_eq!(plan(&p.document, &new).unwrap().document, p.document);

        // Settings for TLS towards the application go with its https://.
        let mut there = a_site_in_use();
        there["upstreams"][1]["targets"] = json!([{"address": "https://10.0.0.5:443"}]);
        there["upstreams"][1]["protocol"] = json!("h2");
        there["upstreams"][1]["tls"] = json!({"server_name": "shop.internal"});
        validates(&there);
        let p = plan(&there, &new).unwrap();
        validates(&p.document);
        let up = &p.document["upstreams"][1];
        assert!(up.get("tls").is_none() && up.get("protocol").is_none());
        assert_eq!(up["health_check"], json!({"path": "/up"}));
        assert!(
            p.notes.iter().any(|n| n.contains("loses tls and protocol")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn two_names_with_the_same_letters_are_two_sites() {
        let first = first_site("a-b.example", "3000");
        let second = first_site("a.b.example", "4000");
        let one = plan(&new_installation(), &first).unwrap().document;
        let two = plan(&one, &second).unwrap().document;
        validates(&two);
        assert_eq!(
            route(&two, "domain-a-b-example"),
            route(&one, "domain-a-b-example")
        );
        assert_eq!(route_of(&two, "a.b.example"), Some("domain-a-b-example-2"));
        assert_eq!(route_of(&two, "a-b.example"), Some("domain-a-b-example"));
        assert_eq!(route_of(&two, "b.example"), None);
        // Each is found again.
        assert_eq!(plan(&two, &second).unwrap().document, two);
        assert_eq!(plan(&two, &first).unwrap().document, two);
        assert!(is_numbered("x-12", "x") && !is_numbered("x-to-https", "x"));
        assert!(!is_numbered("x-", "x") && !is_numbered("xy", "x"));
    }

    #[test]
    fn a_certificate_that_the_operator_made_is_not_changed() {
        // The ACME section as the guide has it: one entry for the first
        // domain, before `domain add`.
        let mut d = doc();
        d["acme"]["certificates"] = json!([
            {"name": "example", "hosts": ["www.example.com", "example.com"]},
            {"name": "other", "hosts": ["other.test"]}
        ]);
        let p = plan(&d, &req(Canonical::Www)).unwrap();
        validates(&p.document);
        assert_eq!(p.document["acme"], d["acme"]);
        assert!(
            p.notes
                .iter()
                .any(|n| n == "certificate example, already there, covers example.com"),
            "{:?}",
            p.notes
        );
        let again = plan(&p.document, &req(Canonical::Www)).unwrap();
        assert_eq!(again.document, p.document);

        // One with only one of the names: the other has its own.
        d["acme"]["certificates"][0]["hosts"] = json!(["example.com"]);
        let p = plan(&d, &req(Canonical::Www)).unwrap();
        validates(&p.document);
        assert_eq!(
            p.document["acme"]["certificates"],
            json!([{"name": "example", "hosts": ["example.com"]},
                   {"name": "other", "hosts": ["other.test"]},
                   {"name": "domain-www-example-com", "hosts": ["www.example.com"]}])
        );

        // Split over two, whose names are not free either.
        d["acme"]["certificates"] = json!([
            {"name": "domain-www-example-com", "hosts": ["example.com"]},
            {"name": "other", "hosts": ["other.test"]}
        ]);
        let p = plan(&d, &req(Canonical::Www)).unwrap();
        validates(&p.document);
        assert_eq!(
            p.document["acme"]["certificates"][2],
            json!({"name": "domain-www-example-com-2", "hosts": ["www.example.com"]})
        );
    }

    #[test]
    fn its_own_certificate_entry_keeps_its_place_on_a_second_run() {
        let once = plan(&doc(), &req(Canonical::Www)).unwrap().document;
        let mut d = once.clone();
        d["acme"]["certificates"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "later", "hosts": ["later.test"]}));
        let again = plan(&d, &req(Canonical::Www)).unwrap().document;
        assert_eq!(again, d, "the same request changes nothing");
    }

    #[test]
    fn refusals_name_the_problem() {
        let mut taken = doc();
        taken["routes"][0]["hosts"] = json!(["example.com"]);
        let e = plan(&taken, &req(Canonical::Www)).unwrap_err();
        assert!(e.contains("other"), "{e}");
        for bad in ["*.example.com", "example", "exa mple.com", "-a.example.com"] {
            let mut r = req(Canonical::Www);
            r.domain = bad.into();
            assert!(plan(&doc(), &r).is_err(), "{bad}");
        }
        let mut r = req(Canonical::Www);
        r.redirect_status = 303;
        assert!(plan(&doc(), &r).is_err());
        let mut r = req(Canonical::Www);
        r.upstream = Some("nope".into());
        assert!(plan(&doc(), &r).unwrap_err().contains("nope"));
        let mut r = req(Canonical::Www);
        r.target = Some("1.2.3.4:80".into());
        assert!(plan(&doc(), &r).is_err(), "upstream and target together");
        // Nobody agrees to an authority's terms for someone else.
        let mut no_acme = doc();
        no_acme.as_object_mut().unwrap().remove("acme");
        for acme in [None, Some(NewAcme::default())] {
            let r = Request {
                acme,
                ..req(Canonical::Www)
            };
            let e = plan(&no_acme, &r).unwrap_err();
            assert!(e.contains("terms of service"), "{e}");
            // Who is no owner can agree to nothing.
            let e = for_no_owner(&e);
            assert!(e.contains("an owner has to") && !e.contains("agree"), "{e}");
        }
        // On a port of its own choice the gateway cannot guess the other.
        let mut no_tls = doc();
        no_tls["listeners"] =
            json!([{"name": "web", "address": "0.0.0.0:8080", "protocol": "http"}]);
        assert!(
            plan(&no_tls, &req(Canonical::Www))
                .unwrap_err()
                .contains("HTTPS listener")
        );
    }

    #[test]
    fn the_first_site_brings_what_https_needs() {
        let r = first_site("example.com", "3000");
        let p = plan(&new_installation(), &r).unwrap();
        let d = &p.document;
        validates(d);
        assert_eq!(
            d["listeners"][1],
            json!({"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"})
        );
        assert_eq!(
            d["acme"],
            json!({"directory_url": "https://acme-v02.api.letsencrypt.org/directory",
                   "agree_to_terms": true, "storage_dir": "/var/lib/ployrix-gateway/acme",
                   "certificates": [{"name": "domain-example-com", "hosts": ["example.com"]},
                                    {"name": "domain-example-com-alias",
                                     "hosts": ["www.example.com"]}]})
        );
        assert_eq!(d["upstreams"][0]["targets"][0]["address"], "127.0.0.1:3000");
        assert_eq!(d["upstreams"][0]["tenant"], "default");
        let main = route(d, "domain-example-com");
        assert_eq!(main["listeners"], json!(["websecure"]));
        assert_eq!(p.names, ["example.com", "www.example.com"]);
        assert_eq!(p.notes[0], "https://example.com/ → 127.0.0.1:3000");
        assert!(p.notes.iter().any(|n| n.contains("Let's Encrypt")));

        // The second one finds it all there, and asks for nothing.
        let mut second = first_site("app.example.com", "app:3000, 10.0.0.7:3000");
        second.acme = None;
        let p = plan(d, &second).unwrap();
        validates(&p.document);
        assert_eq!(p.document["listeners"], d["listeners"]);
        assert_eq!(
            p.document["upstreams"][1]["targets"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            p.document["acme"]["certificates"].as_array().unwrap().len(),
            3
        );

        // The address and the name of the plain listener are respected.
        let mut busy = new_installation();
        busy["listeners"] = json!([
            {"name": "websecure", "address": "[::]:80", "protocol": "http"}]);
        let mut staging = r.clone();
        staging.acme = Some(NewAcme {
            agree_to_terms: true,
            email: " mailto:ops@example.com ".into(),
            staging: true,
        });
        let p = plan(&busy, &staging).unwrap();
        // Whoever starts with certificates for tests hears how to end that.
        assert!(
            (p.notes.iter()).any(|n| n.contains("(staging)") && n.contains(LETS_ENCRYPT)),
            "{:?}",
            p.notes
        );
        let d = p.document;
        validates(&d);
        assert_eq!(
            d["listeners"][1],
            json!({"name": "websecure-2", "address": "[::]:443", "protocol": "https"})
        );
        assert_eq!(d["acme"]["contact"], json!(["mailto:ops@example.com"]));
        assert!(
            d["acme"]["directory_url"]
                .as_str()
                .unwrap()
                .contains("staging")
        );
    }

    #[test]
    fn https_listens_where_visitors_come_for_it() {
        let at = |all: Value| {
            let mut d = doc();
            d["listeners"] = all;
            d["routes"][0]["listeners"] = json!([d["listeners"][0]["name"]]);
            d
        };
        let (web, tls) = (
            |ip: &str| json!({"name": "web", "address": format!("{ip}:80"), "protocol": "http"}),
            |name: &str, on: &str| json!({"name": name, "address": on, "protocol": "https"}),
        );
        let of = |d: &Value| {
            let p = plan(d, &first_site("shop.example", "3000")).unwrap();
            validates(&p.document);
            let on = route(&p.document, "domain-shop-example")["listeners"].clone();
            let all: Vec<String> = (list(&p.document, "listeners").skip(1))
                .map(|l| format!("{} {}", l["name"].as_str().unwrap(), l["address"]))
                .map(|l| l.replace('"', ""))
                .collect();
            (all, on, p.notes.join("; "))
        };
        // One for the panel on a port of its own is not where they come.
        let panel = tls("panel", "0.0.0.0:9443");
        let (all, on, said) = of(&at(json!([web("0.0.0.0"), panel])));
        assert_eq!(all, ["panel 0.0.0.0:9443", "websecure 0.0.0.0:443"]);
        assert_eq!(on, json!(["panel", "websecure"]));
        assert!(
            said.contains("a listener for HTTPS on 0.0.0.0:443"),
            "{said}"
        );
        // All addresses, of either family, are also this one.
        for (plain, secure) in [
            ("0.0.0.0", "[::]:443"),
            ("[::]", "0.0.0.0:443"),
            ("203.0.113.7", "0.0.0.0:443"),
            ("203.0.113.7", "203.0.113.7:443"),
        ] {
            let (all, _, said) = of(&at(json!([web(plain), tls("secure", secure)])));
            assert_eq!(all, [format!("secure {secure}")], "{said}");
        }
        // One on another address is not.
        let (all, _, _) = of(&at(json!([web("203.0.113.7"), tls("in", "10.0.0.1:443")])));
        assert_eq!(all, ["in 10.0.0.1:443", "websecure 203.0.113.7:443"]);
        // Two addresses for visitors, one with HTTPS.
        let mut inside = web("10.0.0.1");
        inside["name"] = json!("inside");
        let (all, _, said) = of(&at(json!([
            web("203.0.113.7"),
            inside,
            tls("secure", "203.0.113.7:443")
        ])));
        assert_eq!(all.len(), 2);
        assert!(
            said.contains("10.0.0.1: plain HTTP is served there"),
            "{said}"
        );
        // One that only this machine reaches is in the way of another.
        let own = tls("own", "127.0.0.1:443");
        let (all, _, said) = of(&at(json!([web("0.0.0.0"), own])));
        assert_eq!(all, ["own 127.0.0.1:443"]);
        assert!(
            said.contains("this machine's own address only (own)"),
            "{said}"
        );
        // Ports that a container maps say nothing about where they come to.
        let mapped = json!([{"name": "web", "address": "0.0.0.0:8080", "protocol": "http"},
                            tls("secure", "0.0.0.0:8443")]);
        assert_eq!(of(&at(mapped)).0, ["secure 0.0.0.0:8443"]);
        // Port 443 of something else: another way in for HTTPS will do.
        let other = json!({"name": "vpn", "address": "0.0.0.0:443", "protocol": "tcp"});
        let r = first_site("shop.example", "3000");
        let e = plan(&at(json!([web("0.0.0.0"), other])), &r).unwrap_err();
        assert!(e.contains("port 443 is that of listener vpn (tcp)"), "{e}");
        let both = at(json!([
            web("0.0.0.0"),
            other,
            tls("secure", "0.0.0.0:8443")
        ]));
        assert_eq!(of(&both).0.len(), 2);
        // Whose word about a client's address counts is not decided here.
        let mut behind = web("0.0.0.0");
        behind["trusted_proxies"] = json!(["10.0.0.0/8"]);
        let (_, _, said) = of(&at(json!([behind])));
        assert!(said.contains("websecure trusts none yet"), "{said}");
    }

    #[test]
    fn a_domain_can_lead_to_another_site() {
        let mut r = first_site("old.example", "3000");
        r.canonical = Canonical::Www;
        r.redirect_status = 301;
        r.keep = Some(Keep::Query);
        r.target = None;
        r.redirect_to = Some("https://new.example/welcome".into());
        let action = json!({"type": "redirect", "to": "https://new.example/welcome",
                            "status": 301, "keep_query": true});
        let p = plan(&doc(), &r).unwrap();
        validates(&p.document);
        // One route for every name, and no hop before it.
        let of_site: Vec<&Value> = (list(&p.document, "routes"))
            .filter(|r| r["id"] != "other")
            .collect();
        assert_eq!(
            of_site,
            [&json!({
                "id": "domain-www-old-example", "tenant": "t", "action": action,
                "hosts": ["www.old.example", "old.example"], "listeners": ["web", "websecure"],
            })]
        );
        assert_eq!(p.document["upstreams"], doc()["upstreams"]);
        assert_eq!(
            p.document["acme"]["certificates"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            p.notes[0],
            "http(s)://www.old.example/… and http(s)://old.example/… → https://new.example/welcome (301, one hop, the query is kept, the path is not)"
        );
        assert_eq!(plan(&p.document, &r).unwrap().document, p.document);

        // A site that was there leads away under the rules it has.
        let there = a_site_in_use();
        r.domain = "shop.example".into();
        r.canonical = Canonical::Auto;
        r.keep = None;
        let p = plan(&there, &r).unwrap();
        validates(&p.document);
        let site = route(&p.document, "domain-shop-example");
        assert_eq!(site["hosts"], json!(["shop.example", "www.shop.example"]));
        assert_eq!(site["middlewares"]["ip_allowlist"], json!(["10.0.0.0/8"]));
        assert_eq!(site["tenant"], "shop");
        assert_eq!(route_of(&p.document, "www.shop.example"), None);
        assert_eq!(p.document["acme"], there["acme"]);
        assert!(p.notes[0].ends_with("(until now: 10.0.0.5:80 and 10.0.0.6:80)"));
        // And back.
        let back = first_site("shop.example", "10.0.0.5:80, 10.0.0.6:80");
        let p = plan(&p.document, &back).unwrap();
        validates(&p.document);
        for (id, hosts) in [
            ("domain-shop-example", json!(["shop.example"])),
            ("domain-shop-example-alias", json!(["www.shop.example"])),
        ] {
            assert_eq!(route(&p.document, id)["hosts"], hosts);
        }

        for (to, why) in [
            ("javascript:alert(1)", "redirect to javascript:alert(1): "),
            ("javascript://alert(1)", "absolute URL"),
            ("//new.example", "redirect to //new.example: "),
            ("me:secret@new.example", "user name or password"),
            ("https://www.shop.example/shop/x", "canonical none"),
            ("http://shop.example", "the domain itself"),
            ("shop.example/shop/welcome", "the domain itself"),
        ] {
            r.redirect_to = Some(to.into());
            let e = plan(&there, &r).unwrap_err();
            assert!(e.contains(why) && !e.contains("secret"), "{to}: {e}");
        }
        r.target = Some("3000".into());
        assert!(plan(&there, &r).unwrap_err().contains("one place"));
        let mut r = first_site("shop.example", "3000");
        r.keep = Some(Keep::Path);
        assert!(plan(&there, &r).unwrap_err().contains("redirect_to"));
    }

    /// Who moves to another domain wants each page to be found there.
    #[test]
    fn each_page_leads_to_the_same_page_of_another_site() {
        let mut r = first_site("old.example", "3000");
        r.target = None;
        for (to, origin) in [
            ("new.example", "https://new.example"),
            ("https://new.example/", "https://new.example"),
            ("http://new.example:8080", "http://new.example:8080"),
        ] {
            for keep in [None, Some(Keep::Path)] {
                r.keep = keep;
                r.redirect_to = Some(to.into());
                let p = plan(&doc(), &r).unwrap();
                validates(&p.document);
                let site = route(&p.document, "domain-old-example");
                assert_eq!(site["hosts"], json!(["old.example", "www.old.example"]));
                assert_eq!(
                    site["middlewares"],
                    json!({"redirect": {"to": origin, "permanent": true, "status": 308}})
                );
                assert_eq!(site["action"], json!({"type": "respond", "status": 404}));
                assert_eq!(
                    p.notes[0],
                    format!(
                        "http(s)://old.example/… and http(s)://www.old.example/… → {origin}/… (308, one hop, path and query kept)"
                    )
                );
                assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
            }
        }
        // One page for all of them: on request, or where the URL is of one.
        for (to, keep, with_query) in [
            ("new.example", Keep::None, false),
            ("new.example", Keep::Query, true),
            ("new.example/welcome", Keep::Query, true),
            ("new.example/?lang=en", Keep::None, false),
        ] {
            r.keep = Some(keep);
            r.redirect_to = Some(to.into());
            let p = plan(&doc(), &r).unwrap();
            validates(&p.document);
            let site = route(&p.document, "domain-old-example");
            assert_eq!(site["action"]["type"], "redirect");
            let all = website(to).unwrap();
            assert_eq!(site["action"]["to"], all.as_str(), "{to}");
            assert_eq!(site["action"]["keep_query"] == true, with_query, "{to}");
            assert!(site.get("middlewares").is_none(), "{site}");
        }
        r.keep = None;
        r.redirect_to = Some("new.example/welcome".into());
        let one = plan(&doc(), &r).unwrap();
        assert!(one.notes[0].contains("path and query are not kept"));
        r.keep = Some(Keep::Path);
        assert!(plan(&doc(), &r).unwrap_err().contains("one page"));
    }

    #[test]
    fn websites_that_lead_to_each_other_are_refused() {
        let mut r = first_site("a.example", "3000");
        r.target = None;
        let mut leads = |doc: &Value, from: &str, to: &str| {
            r.domain = from.into();
            r.redirect_to = Some(to.into());
            plan(doc, &r).map(|p| p.document)
        };
        let ab = leads(&doc(), "a.example", "b.example").unwrap();
        let why = leads(&ab, "b.example", "https://www.a.example/x").unwrap_err();
        assert!(why.contains("www.a.example leads to b.example"), "{why}");
        // By way of a third, in one page or with every page.
        let abc = leads(&ab, "b.example", "c.example/welcome").unwrap();
        for back in ["a.example", "B.example", "http://www.a.example/x"] {
            assert!(leads(&abc, "c.example", back).is_err(), "{back}");
        }
        // What was turned off, or is for some paths only, is no circle.
        assert!(leads(&ab, "b.example", "a.example").is_err());
        for change in [
            json!({"path_prefix": "/old"}),
            json!({"middlewares": {"redirect": {"to": "https://b.example"}, "disabled": ["redirect"]}}),
        ] {
            let mut d = ab.clone();
            let n = (list(&d, "routes").position(|r| r["id"] == "domain-a-example")).unwrap();
            for (k, v) in change.as_object().unwrap() {
                d["routes"][n][k] = v.clone();
            }
            leads(&d, "b.example", "a.example").unwrap();
        }
        // One that goes round already does not keep the plan.
        let mut d = ab;
        let mut round = json!([]);
        for (from, to) in [("x.example", "y.example"), ("y.example", "x.example")] {
            round.as_array_mut().unwrap().push(json!({
                "id": from, "tenant": "t", "listeners": ["web"], "hosts": [from],
                "action": {"type": "redirect", "to": format!("https://{to}/")}}));
        }
        d["routes"] = round;
        leads(&d, "a.example", "x.example").unwrap();
    }

    #[test]
    fn a_site_does_not_lead_to_a_name_it_keeps() {
        let mut d = plan(&doc(), &req(Canonical::Apex)).unwrap().document;
        let n = (list(&d, "routes").position(|r| r["id"] == "domain-example-com")).unwrap();
        d["routes"][n]["hosts"] = json!(["example.com", "shop.example.com"]);
        let mut r = req(Canonical::Apex);
        r.upstream = None;
        r.redirect_to = Some("https://shop.example.com".into());
        let e = plan(&d, &r).unwrap_err(); // today: Ok, and shop.example.com leads to itself
        assert!(e.contains("shop.example.com"), "{e}");
    }

    #[test]
    fn a_site_with_a_browser_cache_can_lead_away() {
        let mut d = plan(&doc(), &req(Canonical::Apex)).unwrap().document;
        let n = (list(&d, "routes").position(|r| r["id"] == "domain-example-com")).unwrap();
        d["routes"][n]["middlewares"] = json!({"browser_cache": {"preset": "wordpress"}});
        validates(&d);
        let mut r = req(Canonical::Apex);
        r.upstream = None;
        r.redirect_to = Some("https://new.example".into());
        validates(&plan(&d, &r).unwrap().document); // fails today
    }

    #[test]
    fn the_query_stays_behind_once_it_is_not_asked_for() {
        let mut r = first_site("old.example", "3000");
        r.target = None;
        r.redirect_to = Some("new.example".into());
        r.keep = Some(Keep::Query);
        let d = plan(&doc(), &r).unwrap().document;
        assert_eq!(
            route(&d, "domain-old-example")["action"]["keep_query"],
            true
        );
        r.keep = Some(Keep::None);
        let p = plan(&d, &r).unwrap();
        assert!(
            p.notes[0].contains("path and query are not kept"),
            "{:?}",
            p.notes
        );
        let site = route(&p.document, "domain-old-example");
        assert!(site["action"]["keep_query"] != true, "{site}"); // today: still true
    }

    #[test]
    fn a_domain_can_lead_to_its_other_name_elsewhere() {
        let there = plan(&doc(), &first_site("shop.example", "10.0.0.5:80"))
            .unwrap()
            .document;
        let mut r = first_site("shop.example", "3000");
        r.canonical = Canonical::None;
        r.target = None;
        r.redirect_to = Some("https://www.shop.example".into());
        let p = plan(&there, &r).unwrap(); // today: "... would go round in circles"
        validates(&p.document);
        assert_eq!(
            route(&p.document, "domain-shop-example")["hosts"],
            json!(["shop.example"])
        );
    }

    #[test]
    fn a_site_under_its_other_name_says_how_to_go_on() {
        // As `domain add example.com` made it before the name typed was the main one.
        let d = plan(&doc(), &req(Canonical::Www)).unwrap().document;
        match plan(&d, &req(Canonical::Auto)) {
            Ok(p) => assert_eq!(p.document, d),
            Err(e) => assert!(e.contains("canonical"), "{e}"), // today: "change or remove those first"
        }
    }

    #[test]
    fn a_circle_by_way_of_plain_http_is_refused() {
        let mut d = doc();
        let leads = |id: &str, on: &str, to: &str| {
            json!({"id": id, "tenant": "t", "listeners": [on], "hosts": ["b.example"],
                   "middlewares": {"redirect": {"to": to, "permanent": true, "status": 301}},
                   "action": {"type": "respond", "status": 404}})
        };
        d["routes"].as_array_mut().unwrap().extend([
            leads("b-http", "web", "https://b.example"),
            leads("b", "websecure", "https://example.com"),
        ]);
        let mut r = first_site("example.com", "3000");
        r.target = None;
        r.redirect_to = Some("https://b.example".into());
        let e = plan(&d, &r).unwrap_err(); // today: Ok
        assert!(e.contains("round in circles"), "{e}");
    }

    #[test]
    fn the_same_redirect_again_keeps_its_order() {
        let mut r = first_site("old.example", "3000");
        r.target = None;
        r.redirect_to = Some("new.example".into());
        let mut d = plan(&doc(), &r).unwrap().document;
        let n = (list(&d, "routes").position(|r| r["id"] == "domain-old-example")).unwrap();
        d["routes"][n]["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]);
        d["routes"][n]["middlewares"]["order"] = json!(["redirect", "ip_allowlist"]);
        validates(&d);
        assert_eq!(plan(&d, &r).unwrap().document, d); // today: order is ["ip_allowlist"]
    }

    #[test]
    fn a_password_in_a_name_or_beside_a_socket_is_not_repeated() {
        let e = names("https://me:s3cret@shop.example", Canonical::None).unwrap_err();
        assert!(!e.contains("s3cret"), "{e}");
        let e = targets("unix:/run/a.sock,http://me:s3cret@host/x").unwrap_err();
        assert!(!e.contains("s3cret"), "{e}");
    }

    /// A redirect of `domain` in `doc`, as somebody plans it.
    fn leading(doc: &Value, domain: &str, to: &str) -> Result<Plan, String> {
        let mut r = first_site(domain, "3000");
        r.target = None;
        r.redirect_to = Some(to.into());
        plan(doc, &r)
    }

    /// A document in which others lead somewhere: id, listener, host and what
    /// more is set on the route.
    fn with_routes(all: &[(&str, &str, &str, Value)]) -> Value {
        let mut d = doc();
        for (id, on, host, more) in all {
            let mut r = json!({"id": id, "tenant": "t", "listeners": [on], "hosts": [host],
                               "action": {"type": "respond", "status": 404}});
            for (k, v) in more.as_object().unwrap() {
                r[k] = v.clone();
            }
            d["routes"].as_array_mut().unwrap().push(r);
        }
        d
    }

    fn redirect(to: &str) -> Value {
        json!({"middlewares": {"redirect": {"to": to}}})
    }

    #[test]
    fn a_circle_is_followed_as_the_gateway_answers() {
        let back = || redirect("https://a.example");
        let to_https = || json!({"action": {"type": "redirect_https", "status": 308}});
        let page = |path: &str| json!({"path_prefix": path, "action": {"type": "forward", "upstream": "app"}});
        let narrow = |key: &str, v: Value| {
            let mut r = back();
            r[key] = v;
            r
        };
        for (what, routes, to) in [
            (
                "the host",
                vec![("b", "websecure", "b.example", back())],
                "b.example",
            ),
            (
                "a wildcard",
                vec![("b", "websecure", "*.b.example", back())],
                "x.b.example",
            ),
            (
                "a route for all, on a name that is here",
                vec![
                    ("b", "websecure", "b.example", back()),
                    ("all", "web", "*", to_https()),
                ],
                "http://b.example",
            ),
            (
                "the requested host",
                vec![
                    ("b", "web", "b.example", redirect("https://{host}")),
                    ("c", "websecure", "b.example", back()),
                ],
                "http://b.example",
            ),
            (
                "a path of the same page",
                vec![
                    ("b", "websecure", "b.example", page("/shop")),
                    (
                        "c",
                        "websecure",
                        "b.example",
                        narrow("path_prefix", json!("/shop/old")),
                    ),
                ],
                "b.example/shop/old/1",
            ),
            (
                "a path that grows",
                vec![(
                    "b",
                    "websecure",
                    "b.example",
                    json!({"middlewares": {"redirect": {"to": "https://a.example",
                        "path": {"type": "replace_prefix", "with": "/x"}}}}),
                )],
                "b.example",
            ),
        ] {
            let why = leading(&with_routes(&routes), "a.example", to).expect_err(what);
            assert!(why.contains("round in circles"), "{what}: {why}");
        }
        for (what, routes, to) in [
            (
                "another port",
                vec![("b", "websecure", "b.example", back())],
                "https://b.example:8443",
            ),
            (
                "another scheme",
                vec![("b", "web", "b.example", back())],
                "b.example",
            ),
            (
                "a page of another route",
                vec![
                    ("b", "websecure", "b.example", back()),
                    ("c", "websecure", "b.example", page("/shop")),
                ],
                "b.example/shop",
            ),
            (
                "an exact name before a wildcard",
                vec![
                    ("b", "websecure", "*.example", back()),
                    ("c", "websecure", "b.example", page("/")),
                ],
                "b.example",
            ),
            (
                "a name that may be elsewhere",
                vec![("b", "websecure", "*", back())],
                "b.example",
            ),
            (
                "an expression",
                vec![(
                    "b",
                    "websecure",
                    "b.example",
                    narrow("path_regex", json!("^/")),
                )],
                "b.example",
            ),
            (
                "a condition",
                vec![(
                    "b",
                    "websecure",
                    "b.example",
                    narrow("headers", json!([{"name": "x-old", "value": "1"}])),
                )],
                "b.example",
            ),
        ] {
            let p = leading(&with_routes(&routes), "a.example", to);
            p.unwrap_or_else(|e| panic!("{what}: {e}"));
        }
        // A way longer than anyone counts to.
        let names: Vec<String> = (0..40).map(|n| format!("n{n}.example")).collect();
        let mut routes = Vec::new();
        for (n, name) in names.iter().enumerate() {
            let next = names.get(n + 1).map_or("a.example", |n| n.as_str());
            routes.push((
                name.as_str(),
                "websecure",
                name.as_str(),
                redirect(&format!("https://{next}")),
            ));
        }
        let why = leading(&with_routes(&routes), "a.example", "n0.example").unwrap_err();
        assert!(why.contains("round in circles"), "{why}");
        // One that is there without the domain is said.
        let d = with_routes(&[("b", "websecure", "b.example", redirect("https://b.example"))]);
        let p = leading(&d, "a.example", "b.example").unwrap();
        assert!(
            p.notes.iter().any(|n| n.contains("circles already")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn behind_a_mapped_port_a_circle_is_one_too() {
        let mut d = with_routes(&[("b", "websecure", "b.example", redirect("https://a.example"))]);
        d["listeners"][0]["address"] = json!("0.0.0.0:8080");
        d["listeners"][1]["address"] = json!("0.0.0.0:8443");
        let why = leading(&d, "a.example", "b.example").unwrap_err();
        assert!(why.contains("round in circles"), "{why}");
    }

    #[test]
    fn what_protects_an_application_is_not_taken_off_unasked() {
        let there = plan(&doc(), &req(Canonical::Apex)).unwrap().document;
        let n = (list(&there, "routes").position(|r| r["id"] == "domain-example-com")).unwrap();
        for (more, what) in [
            (json!({"waf": {"mode": "block"}}), "waf"),
            (json!({"middlewares": {"api_key": {}}}), "api_key"),
        ] {
            let mut d = there.clone();
            for (k, v) in more.as_object().unwrap() {
                d["routes"][n][k] = v.clone();
            }
            let why = leading(&d, "example.com", "new.example").unwrap_err();
            assert!(why.contains(&format!("protected by {what}")), "{why}");
        }
        let mut d = there;
        d["routes"][n]["retry"] = json!({"attempts": 2});
        d["routes"][n]["middlewares"] = json!({"browser_cache": {"preset": "static"},
                                               "disabled": ["browser_cache"]});
        validates(&d);
        let p = leading(&d, "example.com", "new.example").unwrap();
        validates(&p.document);
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("loses retry, browser_cache")),
            "{:?}",
            p.notes
        );
        assert!(!p.notes.iter().any(|n| n.contains("keeps what was set")));
    }

    #[test]
    fn another_website_is_written_like_a_domain() {
        for (given, url) in [
            ("New.Example", "https://new.example/"),
            (
                "HTTPS://New.Example:8443/A?b",
                "https://new.example:8443/A?b",
            ),
            ("\u{e7}i\u{e7}ek.example", "https://xn--iek-1lab.example/"),
            ("new.example?", "https://new.example/"),
            ("new.example/#", "https://new.example/"),
            (
                "new.example/?to=https://X.example",
                "https://new.example/?to=https://X.example",
            ),
        ] {
            assert_eq!(website(given), Ok(url.to_owned()), "{given}");
        }
    }

    #[test]
    fn without_https_dns_is_no_matter_of_an_issuer() {
        let dns = Dns {
            names: vec![("shop.example".into(), Leads::Nowhere)],
        };
        let by_http = dns.warnings(&Value::Null, true);
        assert!(
            by_http[0].ends_with("Until then visitors do not find it"),
            "{by_http:?}"
        );
        assert!(dns.warnings(&doc(), true)[0].contains("issuer"));
    }

    #[test]
    fn a_certificate_that_is_over_is_said_with_the_plan() {
        let names = ["shop.example".to_owned()];
        let all = |until: u64| {
            json!([{"name": "own", "hosts": names, "source": "file",
                    "certificate": {"names": names, "not_after_unix": until}}])
        };
        assert!(faults_of_certificates(&names, &all(101), 100).is_empty());
        let said = faults_of_certificates(&names, &all(100), 100);
        assert!(said[0].contains("certificate own expired on"), "{said:?}");
    }

    #[test]
    fn the_redirect_of_the_other_name_is_on_again() {
        let mut d = plan(&doc(), &req(Canonical::Apex)).unwrap().document;
        let n = (list(&d, "routes").position(|r| r["id"] == "domain-example-com-alias")).unwrap();
        d["routes"][n]["middlewares"]["disabled"] = json!(["redirect"]);
        let p = plan(&d, &req(Canonical::Apex)).unwrap();
        let alias = route(&p.document, "domain-example-com-alias");
        assert_eq!(alias["middlewares"].get("disabled"), None, "{alias}");
        assert!(p.notes.iter().any(|n| n.contains("is on again")));
    }

    #[test]
    fn a_route_for_some_paths_stays_beside_its_site() {
        let r = first_site("shop.example", "10.0.0.5:80");
        let mut d = plan(&doc(), &r).unwrap().document;
        let api = json!({"id": "api", "tenant": "t", "listeners": ["websecure"],
                         "hosts": ["shop.example"], "path_prefix": "/api",
                         "action": {"type": "forward", "upstream": "app"}});
        d["routes"].as_array_mut().unwrap().push(api.clone());
        let mut to = first_site("shop.example", "10.0.0.6:80");
        let p = plan(&d, &to).unwrap();
        validates(&p.document);
        assert_eq!(route(&p.document, "api"), &api);
        assert!(
            p.notes
                .iter()
                .any(|n| n == "route api for the path /api stays as it is")
        );
        // Not where the site comes to a listener without it: `/api` would be
        // the site's there.
        let mut plain = first_site("shop.example", "10.0.0.5:80");
        plain.https = false;
        let mut d = plan(&doc(), &plain).unwrap().document;
        let mut api = api;
        api["listeners"] = json!(["web"]);
        d["routes"].as_array_mut().unwrap().push(api);
        let why = plan(&d, &to).unwrap_err();
        assert!(why.contains("listener websecure, where route api"), "{why}");
        // A new site is not laid beside it, and one for every path is in the way.
        to.domain = "new.example".into();
        d["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "n", "tenant": "t",
            "listeners": ["web"], "hosts": ["new.example"], "path_prefix": "/n",
            "action": {"type": "forward", "upstream": "app"}}));
        assert!(plan(&d, &to).unwrap_err().contains("already served"));
    }

    /// `api` on `listener` for `/admin` of `host`, for some addresses only.
    fn guarded(d: &Value, host: &str, listener: &str) -> Value {
        let mut d = d.clone();
        d["routes"].as_array_mut().unwrap().push(json!({
            "id": "admin", "tenant": "t", "listeners": [listener], "hosts": [host],
            "path_prefix": "/admin", "middlewares": {"ip_allowlist": ["10.0.0.0/8"]},
            "action": {"type": "forward", "upstream": "app"}}));
        d
    }

    #[test]
    fn a_protected_path_is_not_opened_where_the_site_only_led_on() {
        let site = |https: bool| {
            let mut r = first_site("a.example", "10.0.0.5:80");
            (r.canonical, r.https) = (Canonical::None, https);
            r
        };
        // By plain HTTP there was only the redirect to HTTPS.
        let d = plan(&doc(), &site(true)).unwrap().document;
        let d = guarded(&d, "a.example", "websecure");
        let why = plan(&d, &site(false)).unwrap_err();
        assert!(why.contains("listener web, where route admin"), "{why}");
        assert!(plan(&d, &site(true)).is_ok());
        // One that led elsewhere on both becomes an application again.
        let mut away = site(true);
        (away.target, away.redirect_to) = (None, Some("b.example".into()));
        let there = plan(&doc(), &away).unwrap().document;
        for (on, https, opens) in [
            ("websecure", false, Some("web")),
            ("web", false, None),
            ("web", true, Some("websecure")),
            ("websecure", true, None),
        ] {
            let d = guarded(&there, "a.example", on);
            let p = plan(&d, &site(https));
            match opens {
                None => assert!(p.is_ok(), "{on} {https}: {p:?}"),
                Some(new) => {
                    let why = p.unwrap_err();
                    assert!(why.contains(&format!("listener {new}, where")), "{why}");
                }
            }
            // To lead elsewhere opens nothing.
            assert!(plan(&d, &away).is_ok());
        }
    }

    #[test]
    fn a_protected_path_of_a_name_that_is_kept_is_not_opened() {
        let mut r = first_site("a.example", "10.0.0.5:80");
        (r.canonical, r.https) = (Canonical::None, false);
        let there = plan(&doc(), &r).unwrap().document;
        for (host, for_path) in [
            ("www.a.example", "www.a.example"),
            ("*.a.example", "x.a.example"),
        ] {
            let mut d = there.clone();
            let n = (list(&d, "routes").position(|r| r["id"] == "domain-a-example")).unwrap();
            d["routes"][n]["hosts"] = json!(["a.example", host]);
            let d = guarded(&d, for_path, "web");
            r.https = true;
            let p = plan(&d, &r);
            if host == "www.a.example" {
                let why = p.unwrap_err();
                assert!(why.contains("www.a.example would"), "{why}");
                assert!(
                    why.contains("listener websecure, where route admin"),
                    "{why}"
                );
            } else {
                // (That host stays where it was.)
                assert!(p.is_ok(), "{p:?}");
            }
            // Planned again where it is, the route is named.
            r.https = false;
            let p = plan(&d, &r).unwrap();
            let named = |n: &String| n.starts_with("route admin for the path /admin");
            assert_eq!(p.notes.iter().any(named), host == for_path, "{:?}", p.notes);
        }
        // Nor for a host that an operator added to a site that led elsewhere:
        // it answers itself again where that was.
        let mut away = first_site("a.example", "3000");
        away.canonical = Canonical::None;
        (away.target, away.redirect_to) = (None, Some("b.example".into()));
        let mut d = plan(&doc(), &away).unwrap().document;
        let n = (list(&d, "routes").position(|r| r["id"] == "domain-a-example")).unwrap();
        d["routes"][n]["hosts"] = json!(["a.example", "*.a.example"]);
        let d = guarded(&d, "x.a.example", "websecure");
        r.https = true;
        let why = plan(&d, &r).unwrap_err();
        assert!(why.contains("x.a.example would"), "{why}");
    }

    #[test]
    fn a_name_below_a_domain_keeps_the_names_it_was_set_up_with() {
        for https in [true, false] {
            for typed in ["app.shop.example", "www.app.shop.example"] {
                // (As the published version did without --canonical.)
                let mut r = first_site(typed, "10.0.0.5:8080");
                (r.canonical, r.https) = (Canonical::Www, https);
                let d = plan(&doc(), &r).unwrap().document;
                r.canonical = Canonical::Auto;
                let p = plan(&d, &r).unwrap();
                assert_eq!(p.document, d, "{typed} {https}");
                assert_eq!(p.names, ["www.app.shop.example", "app.shop.example"]);
            }
        }
        // A new one has no other name, and one can still be taken off.
        let r = first_site("app.shop.example", "10.0.0.5:8080");
        assert_eq!(plan(&doc(), &r).unwrap().names, ["app.shop.example"]);
        let mut apex = r.clone();
        apex.canonical = Canonical::Apex;
        let d = plan(&doc(), &apex).unwrap().document;
        assert_eq!(plan(&d, &r).unwrap().document, d);
        apex.canonical = Canonical::None;
        assert_eq!(plan(&d, &apex).unwrap().names, ["app.shop.example"]);
    }

    #[test]
    fn a_port_of_another_server_makes_no_circle() {
        let mut d = with_routes(&[("b", "websecure", "b.example", redirect("http://a.example"))]);
        d["listeners"][1]["address"] = json!("0.0.0.0:8443");
        let mut r = first_site("a.example", "3000");
        (r.canonical, r.https) = (Canonical::None, false);
        (r.target, r.redirect_to) = (None, Some("https://b.example".into()));
        assert!(plan(&d, &r).is_ok());
        // (The same with its port is one.)
        r.redirect_to = Some("https://b.example:8443".into());
        assert!(plan(&d, &r).unwrap_err().contains("round in circles"));
    }

    #[test]
    fn a_circle_for_some_visitors_is_said() {
        let mut r = first_site("a.example", "3000");
        (r.canonical, r.https) = (Canonical::None, false);
        (r.target, r.redirect_to) = (None, Some("http://b.example".into()));
        let circles = |d: &Value| -> Vec<String> {
            let mut notes = plan(d, &r).unwrap().notes;
            notes.retain(|n| n.contains("round in circles"));
            notes
        };
        let mut d = with_routes(&[
            ("b", "web", "b.example", redirect("http://a.example")),
            (
                "b-in",
                "in",
                "b.example",
                json!({"action": {"type": "forward", "upstream": "app"}}),
            ),
        ]);
        let inside = json!({"name": "in", "address": "10.0.0.1:80", "protocol": "http"});
        d["listeners"].as_array_mut().unwrap().push(inside);
        assert_eq!(
            circles(&d),
            [
                "some visitors would go round in circles: on listener web, route b leads from http://b.example to http://a.example"
            ]
        );
        // Two ways that both arrive are none.
        let n = (list(&d, "routes").position(|r| r["id"] == "b")).unwrap();
        d["routes"][n]["middlewares"]["redirect"]["to"] = json!("http://c.example");
        assert_eq!(circles(&d), [""; 0]);
        // By a route for every host, if the other name leads to this server.
        let d = with_routes(&[("all", "web", "*", redirect("http://a.example"))]);
        assert_eq!(
            circles(&d),
            [
                "if b.example leads to this server too, visitors would go round in circles: on listener web, route all leads from http://b.example to http://a.example"
            ]
        );
        let d = with_routes(&[("all", "web", "*", redirect("http://c.example"))]);
        // (That one goes round by itself.)
        assert!(circles(&d)[0].contains("to http://c.example"));
        let d = with_routes(&[(
            "all",
            "web",
            "*",
            json!({"action": {"type": "redirect_https", "status": 308}}),
        )]);
        assert_eq!(circles(&d), [""; 0]);
    }

    #[test]
    fn no_refusal_repeats_a_password_or_a_token() {
        let of = |target: Option<&str>, to: Option<&str>| {
            let mut r = first_site("a.example", "3000");
            r.target = target.map(str::to_owned);
            r.redirect_to = to.map(str::to_owned);
            r.keep = to.map(|_| Keep::Path);
            r
        };
        for target in [
            "unix:me:s3cret@h",
            "app:80/?token=s3cret",
            "https://app:80/?token=s3cret",
            "https://app/x?token=s3cret",
            "app?token=s3cret",
        ] {
            let why = plan(&doc(), &of(Some(target), None)).unwrap_err();
            assert!(!why.contains("s3"), "{target}: {why}");
        }
        for to in [
            "https://b.example/x?token=s3cret",
            "https://me:s3/cret@b.example",
            "https://me:s3?cret@b.example",
            "https://me:s3cret@b.example",
        ] {
            let why = plan(&doc(), &of(None, Some(to))).unwrap_err();
            assert!(!why.contains("s3"), "{to}: {why}");
        }
        let mut r = of(None, Some("https://a.example/?token=s3cret"));
        r.keep = None;
        let why = plan(&doc(), &r).unwrap_err();
        assert!(why.contains("the domain itself"), "{why}");
        assert!(!why.contains("s3cret"), "{why}");
        // An @ in a socket's path is one.
        assert!(targets("unix:/run/app@1.sock").is_ok());
    }

    /// Listeners inside and outside, where not every address has both.
    fn mixed() -> Value {
        listening(&[
            ("lo-tls", "127.0.0.1:443", "https"),
            ("in", "10.0.0.1:80", "http"),
            ("tls", "203.0.113.5:443", "https"),
            ("all-tls", "0.0.0.0:443", "https"),
            ("web", "203.0.113.5:80", "http"),
        ])
    }

    #[test]
    fn the_same_redirect_again_adds_no_listener() {
        let mut r = first_site("shop.example", "10.0.0.5:80");
        r.canonical = Canonical::None;
        let d = plan(&mixed(), &r).unwrap().document;
        let d = moved(&d, [&["lo-tls", "in", "tls"], &[], &[]]);
        (r.target, r.redirect_to) = (None, Some("b.example".into()));
        r.keep = Some(Keep::None);
        let p = plan(&d, &r).unwrap();
        assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
    }

    #[test]
    fn where_a_site_answers_again_after_a_redirect_is_said() {
        let mut site = first_site("shop.example", "/srv/www");
        site.canonical = Canonical::None;
        let d = plan(&mixed(), &site).unwrap().document;
        let mut d = moved(&d, [&["tls", "in"], &[], &[]]);
        let mut away = site.clone();
        (away.target, away.redirect_to) = (None, Some("b.example".into()));
        site.https = false;
        d = plan(&d, &site).unwrap().document;
        d = plan(&d, &away).unwrap().document;
        site.https = true;
        let p = plan(&d, &site).unwrap();
        let on = places(&p.document)[0].clone();
        assert!(on.contains(&"all-tls".to_owned()), "{on:?}");
        let said = p.notes.join("; ");
        assert!(
            said.contains("shop.example answers itself now on listener")
                && said.contains("all-tls (0.0.0.0:443)"),
            "{said}"
        );
        // Once only.
        let again = plan(&p.document, &site).unwrap().notes.join("; ");
        assert!(!again.contains("answers itself now"), "{again}");
    }

    /// Listeners for visitors and for those inside, and a site on both.
    fn inside_and_outside(inner: [&str; 2]) -> Value {
        let mut d = doc();
        d["listeners"] = json!([
            {"name": "web", "address": "203.0.113.7:80", "protocol": "http"},
            {"name": "websecure", "address": "203.0.113.7:443", "protocol": "https"},
            {"name": "in", "address": inner[0], "protocol": "http"},
            {"name": "in-tls", "address": inner[1], "protocol": "https"}
        ]);
        let p = plan(&d, &first_site("shop.example", "10.0.0.5:80")).unwrap();
        validates(&p.document);
        p.document
    }

    fn on(d: &Value, id: &str) -> Vec<String> {
        let all = list(d, "routes").filter(|r| r["id"] == id);
        all.flat_map(|r| strs(&r["listeners"]).map(str::to_owned))
            .collect()
    }

    /// Its operator took it off the address that visitors reach: planning it
    /// again must not put it back there.
    #[test]
    fn a_site_for_those_inside_stays_inside() {
        for inner in [
            ["10.0.0.1:80", "10.0.0.1:443"],
            ["10.0.0.1:8080", "10.0.0.1:8443"],
        ] {
            let mut there = inside_and_outside(inner);
            for r in there["routes"].as_array_mut().unwrap() {
                match r["id"].as_str().unwrap() {
                    "domain-shop-example" => r["listeners"] = json!(["in-tls"]),
                    "domain-shop-example-to-https" => r["listeners"] = json!(["in"]),
                    "domain-shop-example-alias" => r["listeners"] = json!(["in", "in-tls"]),
                    _ => {}
                }
            }
            validates(&there);
            let again = |target: &str, https: bool, redirect_to: Option<&str>| {
                let mut r = first_site("shop.example", target);
                r.https = https;
                if let Some(to) = redirect_to {
                    r.target = None;
                    r.redirect_to = Some(to.into());
                }
                let p = plan(&there, &r).unwrap();
                validates(&p.document);
                let public: Vec<String> = list(&p.document, "routes")
                    .filter(|r| r["id"] != "other")
                    .filter(|r| strs(&r["listeners"]).any(|l| l == "web" || l == "websecure"))
                    .map(|r| format!("{} {}", r["id"], r["listeners"]))
                    .collect();
                assert_eq!(
                    public, [""; 0],
                    "{inner:?} {target} {https} {redirect_to:?}"
                );
                p
            };
            // The same again, another application, without HTTPS, elsewhere.
            assert_eq!(again("10.0.0.5:80", true, None).document, there);
            let p = again("10.0.0.6:80", true, None);
            assert_eq!(on(&p.document, "domain-shop-example"), ["in-tls"]);
            assert_eq!(on(&p.document, "domain-shop-example-to-https"), ["in"]);
            let p = again("10.0.0.5:80", false, None);
            assert_eq!(on(&p.document, "domain-shop-example"), ["in"]);
            again("10.0.0.5:80", true, Some("new.example"));
        }
    }

    /// Where nothing listens inside for what is asked, it is refused rather
    /// than served outside.
    #[test]
    fn what_has_no_listener_inside_is_not_served_outside() {
        let mut there = inside_and_outside(["10.0.0.1:80", "10.0.0.1:443"]);
        for r in there["routes"].as_array_mut().unwrap() {
            if r["id"] != "other" {
                r["listeners"] = json!(["in-tls"]);
            }
        }
        for a in ["routes", "listeners"] {
            let gone = |v: &Value| v["id"] == "domain-shop-example-to-https" || v["name"] == "in";
            there[a].as_array_mut().unwrap().retain(|v| !gone(v));
        }
        validates(&there);
        // Plain HTTP only sends to HTTPS, and nobody inside comes by it.
        let p = plan(&there, &first_site("shop.example", "10.0.0.6:80")).unwrap();
        validates(&p.document);
        assert_eq!(on(&p.document, "domain-shop-example"), ["in-tls"]);
        assert_eq!(on(&p.document, "domain-shop-example-to-https"), [""; 0]);
        let said = p.notes.join("; ");
        assert!(!said.contains("http://shop.example/… →"), "{said}");
        let mut plain = first_site("shop.example", "10.0.0.6:80");
        plain.https = false;
        let e = plan(&there, &plain).unwrap_err();
        assert!(
            e.contains("listener in-tls alone") && e.contains("plain HTTP"),
            "{e}"
        );
    }

    /// `doc()` with these listeners instead: name, address and protocol.
    fn listening(all: &[(&str, &str, &str)]) -> Value {
        let mut d = doc();
        d["listeners"] = (all.iter())
            .map(|(name, at, protocol)| json!({"name": name, "address": at, "protocol": protocol}))
            .collect();
        let plain = all.iter().find(|l| l.2 == "http").expect("plain HTTP");
        d["routes"][0]["listeners"] = json!([plain.0]);
        d
    }

    /// `d` with a certificate, as a machine with HTTPS has one before a site
    /// comes to it.
    fn certified(mut d: Value) -> Value {
        d["acme"]["certificates"] = json!([{"name": "other", "hosts": ["other.test"]}]);
        d
    }

    /// `d` after its operator moved the routes of shop.example by hand: the
    /// one that serves, the one to HTTPS and that of www. None: it is gone.
    fn moved(d: &Value, to: [&[&str]; 3]) -> Value {
        let mut d = d.clone();
        let ids = route_ids("domain-shop-example");
        let all = d["routes"].as_array_mut().unwrap();
        for (id, to) in ids.iter().zip(to) {
            all.retain(|r| r["id"] != id.as_str() || !to.is_empty());
            for r in all.iter_mut().filter(|r| r["id"] == id.as_str()) {
                r["listeners"] = json!(to);
            }
        }
        d
    }

    /// Where those three are.
    fn places(d: &Value) -> [Vec<String>; 3] {
        route_ids("domain-shop-example").map(|id| on(d, &id))
    }

    /// Plans shop.example, with HTTPS or without.
    fn shop(d: &Value, https: bool) -> Result<Plan, String> {
        let mut r = first_site("shop.example", "10.0.0.5:80");
        r.https = https;
        plan(d, &r)
    }

    /// One for every address on another port is for those as well whom a
    /// listener of their own keeps from the site.
    #[test]
    fn another_port_of_every_address_is_not_for_a_site_kept_from_one() {
        for every in ["0.0.0.0", "[::]"] {
            let at = [8080, 8443].map(|port| format!("{every}:{port}"));
            let d = certified(listening(&[
                ("in", &at[0], "http"),
                ("in-tls", &at[1], "https"),
                ("office", "10.0.0.1:8080", "http"),
            ]));
            let new = shop(&d, false).unwrap().document;
            assert_eq!(places(&new)[0], ["in", "office"]);
            assert_eq!(places(&shop(&new, true).unwrap().document)[0], ["in-tls"]);

            let there = moved(&new, [&["in"], &[], &["in"]]);
            validates(&there);
            let e = shop(&there, true).unwrap_err();
            for part in [
                "listener in alone",
                &format!("in-tls ({every}:8443)"),
                "is not on office (10.0.0.1:8080)",
                "by hand",
            ] {
                assert!(e.contains(part), "{e}");
            }
        }
    }

    /// What is left of a site outside, its redirects, does not say that it is
    /// served there: the route that serves it says so alone.
    #[test]
    fn a_redirect_outside_does_not_put_a_site_there() {
        for (plain, tls) in [
            (Some("10.0.0.1:8080"), "10.0.0.1:8443"),
            (Some("10.0.0.1:80"), "10.0.0.1:443"),
            // Nothing for plain HTTP inside.
            (None, "10.0.0.1:443"),
        ] {
            let mut all = vec![
                ("web", "203.0.113.7:80", "http"),
                ("websecure", "203.0.113.7:443", "https"),
                ("in-tls", tls, "https"),
            ];
            all.extend(plain.map(|at| ("in", at, "http")));
            let d = shop(&listening(&all), true).unwrap().document;
            let there = moved(&d, [&["in-tls"], &["web"], &["web", "websecure"]]);
            validates(&there);

            let p = shop(&there, true).unwrap();
            assert_eq!(places(&p.document), places(&there), "{plain:?} {tls}");
            assert_eq!(p.document, there);
            let said = p.notes.join("; ");
            assert!(
                said.contains("shop.example stays where it was, on listener in-tls alone"),
                "{said}"
            );

            match (shop(&there, false), plain) {
                (Ok(p), Some(_)) => {
                    validates(&p.document);
                    let now = places(&p.document);
                    assert_eq!(now, [vec!["in"], vec![], vec!["web"]], "{plain:?} {tls}");
                    let said = p.notes.join("; ");
                    assert!(!said.contains("stays where it was"), "{said}");
                }
                (Err(e), None) => assert!(
                    e.contains("listener in-tls alone")
                        && e.contains("plain HTTP")
                        && e.contains("route domain-shop-example")
                        && e.contains("by hand"),
                    "{e}"
                ),
                (other, _) => panic!("{plain:?} {tls}: {other:?}"),
            }
        }
    }

    /// Who listens on another port of the same address is somebody else.
    #[test]
    fn another_port_is_another_place() {
        for ip in ["0.0.0.0", "203.0.113.7", "[::]"] {
            let at = [80, 443, 8080, 8443].map(|port| format!("{ip}:{port}"));
            let d = listening(&[
                ("web", &at[0], "http"),
                ("websecure", &at[1], "https"),
                ("in", &at[2], "http"),
                ("in-tls", &at[3], "https"),
            ]);
            let mut r = first_site("shop.example", "10.0.0.5:80");
            r.canonical = Canonical::None;
            let new = plan(&d, &r).unwrap().document;
            // A site with one route.
            let mut then = |on: &str, https: bool| {
                r.https = https;
                let there = moved(&new, [&[on], &[], &[]]);
                validates(&there);
                let p = plan(&there, &r).unwrap();
                validates(&p.document);
                assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
                (places(&p.document), p.notes.join("; "))
            };
            for (from, https, to, new) in [
                ("in", true, [vec!["in-tls"], vec!["in"], vec![]], &at[3]),
                ("in-tls", false, [vec!["in"], vec![], vec![]], &at[2]),
                // It serves where it did, and a redirect comes beside it.
                ("in-tls", true, [vec!["in-tls"], vec!["in"], vec![]], &at[2]),
            ] {
                let (now, said) = then(from, https);
                assert_eq!(now, to, "{ip} {from} {https}");
                assert!(!said.contains("stays where it was"), "{said}");
                assert!(said.contains(new.as_str()), "{said}");
            }
        }
    }

    /// One listener for HTTPS on every address, and plain HTTP on some.
    #[test]
    fn https_on_every_address_is_for_a_site_that_is_held_back_from_none() {
        let web = ("web", "203.0.113.7:80", "http");
        let inside = ("in", "10.0.0.1:80", "http");
        let every = ("websecure", "0.0.0.0:443", "https");
        for all in [&[web, every][..], &[web, inside, every]] {
            let d = shop(&listening(all), false).unwrap().document;
            let p = shop(&d, true).unwrap();
            validates(&p.document);
            assert_eq!(p.document["listeners"], d["listeners"]);
            let [site, to_https, alias] = places(&p.document);
            assert_eq!(site, ["websecure"]);
            assert_eq!(to_https, places(&d)[0]);
            assert_eq!(alias, [&to_https[..], &site].concat());
            let said = p.notes.join("; ");
            assert!(
                said.contains("websecure (0.0.0.0:443) listens on every address"),
                "{said}"
            );
            // And back: who comes to one of them came to the other.
            let back = shop(&p.document, false).unwrap().document;
            assert_eq!(places(&back), places(&d));
        }
        // It would be served on the other address too, where it is not.
        let d = shop(&listening(&[web, inside, every]), false).unwrap();
        for (at, held) in [("web", "in (10.0.0.1:80)"), ("in", "web (203.0.113.7:80)")] {
            let there = moved(&d.document, [&[at], &[], &["web", "in"]]);
            let e = shop(&there, true).unwrap_err();
            for part in ["websecure (0.0.0.0:443)", held, "by hand"] {
                assert!(e.contains(part), "{at}: {e}");
            }
        }
    }

    /// `0.0.0.0` is every address of IPv4 and none of IPv6; `[::]` is all.
    #[test]
    fn every_address_is_not_the_same_in_both_families() {
        for (plain, tls, more) in [
            ("0.0.0.0:80", "0.0.0.0:443", false),
            ("0.0.0.0:80", "[::]:443", true),
            ("[::]:80", "[::]:443", false),
            ("[::]:80", "0.0.0.0:443", false),
        ] {
            let d = listening(&[("web", plain, "http"), ("tls", tls, "https")]);
            let d = shop(&d, false).unwrap().document;
            let p = shop(&d, true).unwrap();
            validates(&p.document);
            assert_eq!(places(&p.document)[0], ["tls"], "{plain} {tls}");
            let said = p.notes.join("; ");
            assert_eq!(said.contains("listens on every address"), more, "{said}");
            // Plain HTTP at more addresses than HTTPS was is not the way back.
            let back = shop(&p.document, false);
            match (plain, tls) {
                ("[::]:80", "0.0.0.0:443") => {
                    let e = back.unwrap_err();
                    assert!(e.contains("web ([::]:80)") && e.contains("by hand"), "{e}");
                }
                _ => assert_eq!(places(&back.unwrap().document)[0], ["web"]),
            }
        }
        // So HTTPS on 0.0.0.0 is no way in for who comes to an IPv6 address.
        let d = listening(&[
            ("web", "[2001:db8::7]:80", "http"),
            ("tls", "0.0.0.0:443", "https"),
        ]);
        let own = json!({"name": "websecure", "address": "[2001:db8::7]:443", "protocol": "https"});
        let there = shop(&d, false).unwrap().document;
        for from in [&d, &there] {
            let p = shop(from, true).unwrap();
            validates(&p.document);
            assert_eq!(p.document["listeners"][2], own);
            assert!(places(&p.document)[0].contains(&"websecure".to_owned()));
        }
    }

    /// Plain HTTP on every address is not beside HTTPS on an inner one.
    #[test]
    fn plain_http_on_every_address_is_no_way_back_from_one() {
        let d = listening(&[
            ("web", "0.0.0.0:80", "http"),
            ("in-tls", "10.0.0.1:443", "https"),
        ]);
        let there = shop(&d, true).unwrap().document;
        assert_eq!(places(&there)[0], ["in-tls"]);
        let e = shop(&there, false).unwrap_err();
        for part in ["listener in-tls alone", "web (0.0.0.0:80)", "by hand"] {
            assert!(e.contains(part), "{e}");
        }
        assert_eq!(shop(&there, true).unwrap().document, there);
    }

    /// HTTPS comes to the address of the site, not to all that have none.
    #[test]
    fn a_listener_is_added_only_where_the_site_is() {
        let (web, inside) = (
            ("web", "203.0.113.7:80", "http"),
            ("in", "10.0.0.1:80", "http"),
        );
        let secure = ("tls", "203.0.113.7:443", "https");
        for all in [&[web, inside][..], &[web, inside, secure]] {
            let d = shop(&listening(all), false).unwrap().document;
            let there = moved(&d, [&["in"], &[], &["in"]]);
            let p = shop(&there, true).unwrap();
            validates(&p.document);
            let added: Vec<&Value> = list(&p.document, "listeners").skip(all.len()).collect();
            assert_eq!(
                added,
                [&json!({"name": "websecure", "address": "10.0.0.1:443", "protocol": "https"})]
            );
            assert_eq!(
                places(&p.document),
                [vec!["websecure"], vec!["in"], vec!["in", "websecure"]]
            );
            let said = p.notes.join("; ");
            assert!(said.contains("for HTTPS on 10.0.0.1:443"), "{said}");
            assert!(!said.contains("203.0.113.7"), "{said}");
        }
    }

    /// Port 443 is something else's: the site stays rather than going where
    /// nobody comes for HTTPS.
    #[test]
    fn a_site_is_not_put_beside_a_port_443_of_something_else() {
        let d = listening(&[
            ("web", "0.0.0.0:80", "http"),
            ("vpn", "0.0.0.0:443", "tcp"),
            ("tls", "0.0.0.0:8443", "https"),
        ]);
        let there = shop(&d, false).unwrap().document;
        let e = shop(&there, true).unwrap_err();
        for part in [
            "listener web alone",
            "port 443 is that of listener vpn (tcp)",
            "by hand",
        ] {
            assert!(e.contains(part), "{e}");
        }
        // Put there by hand, it is where its operator wants it.
        let there = moved(&there, [&["tls"], &[], &["tls"]]);
        let p = shop(&there, true).unwrap();
        assert_eq!(places(&p.document)[0], ["tls"]);
    }

    /// Without a port 80 a site goes where there is one place for it, and
    /// nowhere by a guess: not to port 443 either, where visitors come.
    #[test]
    fn without_a_port_80_nothing_is_guessed() {
        let web = ("web", "0.0.0.0:8080", "http");
        let alt = ("alt", "0.0.0.0:8081", "http");
        let tls = ("tls", "0.0.0.0:8443", "https");
        let panel = ("panel", "0.0.0.0:9443", "https");
        let websecure = ("websecure", "0.0.0.0:443", "https");
        // The ports of a container that are led there from others, also
        // beside one that visitors come to as it is.
        for all in [&[web, tls][..], &[web, websecure, tls]] {
            let d = shop(&listening(all), false).unwrap().document;
            let p = shop(&d, true).unwrap();
            validates(&p.document);
            assert_eq!(
                places(&p.document),
                [vec!["tls"], vec!["web"], vec!["web", "tls"]]
            );
            let back = shop(&p.document, false).unwrap().document;
            assert_eq!(places(&back), places(&d));
        }
        // A new site is where visitors come, and has a way back.
        let new = shop(&listening(&[web, websecure]), true).unwrap().document;
        assert_eq!(places(&new)[0], ["websecure"]);
        assert_eq!(places(&shop(&new, false).unwrap().document)[0], ["web"]);
        let e = |all: &[(&str, &str, &str)], on: &[&str], https: bool| {
            let d = shop(&listening(all), true).unwrap().document;
            shop(&moved(&d, [on, &[], &[]]), https).unwrap_err()
        };
        // Which of two is meant is not seen.
        let two = e(&[web, tls, panel], &["web"], true);
        assert!(two.contains("tls (0.0.0.0:8443)") && two.contains("panel (0.0.0.0:9443)"));
        let back = e(&[web, alt, tls], &["tls"], false);
        assert!(back.contains("web (") && back.contains("alt ("), "{back}");
        let held = e(&[web, alt, websecure], &["alt"], true);
        assert!(held.contains("websecure (0.0.0.0:443)"), "{held}");
        // Not at all addresses either, where it was at one.
        let inside = ("in", "10.0.0.1:8080", "http");
        let more = e(&[inside, websecure], &["in"], true);
        assert!(
            more.contains("HTTPS at 10.0.0.1 alone") && more.contains("websecure (0.0.0.0:443)"),
            "{more}"
        );
        for e in [two, back, held, more] {
            assert!(e.contains("by hand"), "{e}");
        }
    }

    /// Between two listeners of one address, too, nothing is chosen.
    #[test]
    fn one_of_two_listeners_inside_is_not_chosen() {
        let d = listening(&[
            ("web", "0.0.0.0:80", "http"),
            ("websecure", "0.0.0.0:443", "https"),
            ("in", "0.0.0.0:8080", "http"),
            ("in-tls", "0.0.0.0:8443", "https"),
            ("panel", "0.0.0.0:9443", "https"),
        ]);
        let new = shop(&d, false).unwrap().document;
        let e = shop(&moved(&new, [&["in"], &[], &["in"]]), true).unwrap_err();
        for part in ["in-tls (0.0.0.0:8443)", "panel (0.0.0.0:9443)", "by hand"] {
            assert!(e.contains(part), "{e}");
        }
        // On port 80 too it goes to port 443, and is on neither of them. Who
        // came to the other port has it there as well: nothing is missing.
        let p = shop(&new, true).unwrap();
        validates(&p.document);
        assert_eq!(places(&p.document)[0], ["websecure"]);
        let said = p.notes.join("; ");
        assert!(!said.contains("beside listener"), "{said}");
    }

    /// The redirect of its other name is the wizard's: it changes with the
    /// site, and nobody has to set it again.
    #[test]
    fn the_wizards_own_redirect_is_no_loss() {
        let with = shop(&doc(), true).unwrap().document;
        let without = shop(&doc(), false).unwrap().document;
        for (d, https, to) in [
            (&with, false, "http://shop.example"),
            (&without, true, "https://shop.example"),
        ] {
            let p = shop(d, https).unwrap();
            validates(&p.document);
            let alias = route(&p.document, "domain-shop-example-alias");
            assert_eq!(alias["middlewares"]["redirect"]["to"], to);
            let said = p.notes.join("; ");
            assert!(!said.contains("set it again"), "{said}");
        }
        // One of its operator's own is a loss.
        let mut mine = with;
        for r in mine["routes"].as_array_mut().unwrap() {
            if r["id"] == "domain-shop-example-alias" {
                r["middlewares"]["redirect"]["to"] = json!("https://mine.example");
            }
        }
        let said = shop(&mine, false).unwrap().notes.join("; ");
        assert!(
            said.contains(
                "https://mine.example that was set on route domain-shop-example-alias goes"
            ),
            "{said}"
        );
    }

    /// Where `host` is, by whatever routes.
    fn places_of(d: &Value, host: &str) -> Vec<String> {
        let with = list(d, "routes").filter(|r| strs(&r["hosts"]).any(|h| h == host));
        let mut on: Vec<String> = (with.flat_map(|r| strs(&r["listeners"])))
            .map(str::to_owned)
            .collect();
        on.sort_unstable();
        on
    }

    /// Who has the site by plain HTTP is led to HTTPS when it goes there, also
    /// if the redirect for that was left somewhere else.
    #[test]
    fn plain_http_leads_on_from_where_the_site_was() {
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("websecure", "203.0.113.7:443", "https"),
            ("in", "10.0.0.1:8080", "http"),
            ("in-tls", "10.0.0.1:8443", "https"),
        ]);
        let there = shop(&d, true).unwrap().document;
        let there = moved(&there, [&["in"], &["web"], &["web", "websecure"]]);
        let p = shop(&there, true).unwrap();
        validates(&p.document);
        assert_eq!(
            places(&p.document),
            [vec!["in-tls"], vec!["web", "in"], vec!["web", "websecure"]]
        );
        let said = p.notes.join("; ");
        for part in [
            "shop.example is served on listener in-tls (10.0.0.1:8443) now",
            "route domain-shop-example-to-https is on listener in (10.0.0.1:8080) now",
        ] {
            assert!(said.contains(part), "{said}");
        }
        assert_eq!(shop(&p.document, true).unwrap().document, p.document);
    }

    /// The same plan once more opens no listener either, for a site that got
    /// its HTTPS on another port the first time.
    #[test]
    fn one_that_leads_elsewhere_is_planned_twice() {
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("tls", "203.0.113.7:9443", "https"),
            ("in", "10.0.0.1:80", "http"),
            ("db", "10.0.0.1:443", "tcp"),
        ]);
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        away.redirect_to = Some("new.example".into());
        let new = plan(&d, &away).unwrap();
        validates(&new.document);
        assert_eq!(places(&new.document)[0], ["web", "in", "tls"]);
        let same = plan(&new.document, &away).unwrap();
        assert_eq!(same.document, new.document);
        let said = same.notes.join("; ");
        assert!(
            said.contains("shop.example has no HTTPS beside listener web (203.0.113.7:80)"),
            "{said}"
        );
        // One without any HTTPS gets it.
        let mut without = moved(&new.document, [&["web", "in"], &[], &[]]);
        without["listeners"].as_array_mut().unwrap().remove(1);
        let p = plan(&without, &away).unwrap();
        validates(&p.document);
        assert_eq!(places(&p.document)[0], ["web", "in", "websecure"]);
        assert_eq!(plan(&p.document, &away).unwrap().document, p.document);
    }

    /// A site that leads elsewhere is not taken from those who come to it by
    /// HTTPS either, only because it is on an inner listener as well.
    #[test]
    fn one_that_leads_elsewhere_does_not_leave_its_visitors() {
        let d = listening(&[
            ("web", "0.0.0.0:80", "http"),
            ("websecure", "203.0.113.7:443", "https"),
            ("in", "203.0.113.7:8080", "http"),
        ]);
        let there = shop(&d, true).unwrap().document;
        let there = moved(&there, [&["websecure", "in"], &["web"], &[]]);
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        for to in [None, Some("new.example".to_owned())] {
            let mut r = first_site("shop.example", "10.0.0.5:80");
            if to.is_some() {
                r = away.clone();
            }
            (r.https, r.redirect_to) = (false, to);
            let e = plan(&there, &r).unwrap_err();
            for part in [
                "shop.example is served on listener websecure and in alone",
                "web (0.0.0.0:80)",
                "put route domain-shop-example by hand",
            ] {
                assert!(e.contains(part), "{e}");
            }
            // By HTTPS too it is answered on both.
            r.https = true;
            assert!(plan(&there, &r).is_ok());
        }
    }

    /// Hosts that an operator added to a site's routes were added where those
    /// are, and a plan is not about them: they stay there when a route goes to
    /// another listener, leaves one, or is not needed any more.
    #[test]
    fn added_hosts_stay_where_they_are() {
        let asked = |https: bool, canonical, elsewhere: bool| {
            let mut r = first_site("shop.example", "10.0.0.5:80");
            if elsewhere {
                r.target = None;
                r.redirect_to = Some("new.example".into());
            }
            (r.https, r.canonical) = (https, canonical);
            r
        };
        for was_https in [true, false] {
            let mut there = shop(&doc(), true).unwrap().document;
            if !was_https {
                there = shop(&there, false).unwrap().document;
            }
            for r in there["routes"].as_array_mut().unwrap() {
                match r["id"].as_str().unwrap() {
                    "domain-shop-example" => {
                        r["hosts"] = json!(["shop.example", "store.example"]);
                        r["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"]});
                    }
                    // (Whoever wants HTTPS for it has this too.)
                    "domain-shop-example-to-https" => {
                        r["hosts"] = json!(["shop.example", "store.example"]);
                    }
                    "domain-shop-example-alias" => {
                        r["hosts"] = json!(["www.shop.example", "shop.test"]);
                    }
                    _ => {}
                }
            }
            let of = |d: &Value, host: &str, on: &str| -> Value {
                let mut all = list(d, "routes").filter(|r| {
                    strs(&r["hosts"]).any(|h| h == host) && strs(&r["listeners"]).any(|l| l == on)
                });
                let one = all.next().cloned().unwrap_or_default();
                assert!(all.next().is_none(), "{host} on {on}");
                one
            };
            for r in [
                asked(!was_https, Canonical::Auto, false),
                asked(was_https, Canonical::None, false),
                asked(!was_https, Canonical::None, false),
                asked(was_https, Canonical::Auto, true),
                asked(!was_https, Canonical::Auto, true),
            ] {
                let p = plan(&there, &r).unwrap();
                validates(&p.document);
                let said = p.notes.join("; ");
                for host in ["store.example", "shop.test"] {
                    let (was, now) = (places_of(&there, host), places_of(&p.document, host));
                    assert_eq!(was, now, "{host} from {was_https} to {r:?}: {said}");
                    assert!(!said.contains(&format!("{host}: not served")), "{said}");
                }
                // By what they had, but for where the site leads by now.
                let door = if was_https { "websecure" } else { "web" };
                let store = of(&p.document, "store.example", door);
                assert_eq!(store["middlewares"]["ip_allowlist"], json!(["10.0.0.0/8"]));
                if r.redirect_to.is_none() {
                    assert_eq!(store["action"], of(&there, "store.example", door)["action"]);
                }
                if was_https {
                    let to = of(&p.document, "store.example", "web");
                    assert_eq!(to["action"]["type"], "redirect_https");
                }
                let to = if r.https { "https" } else { "http" };
                assert_eq!(
                    of(&p.document, "shop.test", "web")["middlewares"]["redirect"]["to"],
                    format!("{to}://shop.example")
                );
                // Nothing more comes of the same plan.
                assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
            }
            // The names of the site do go, and what stays behind is named.
            let p = shop(&there, !was_https).unwrap();
            let site = route(&p.document, "domain-shop-example");
            assert_eq!(site["hosts"], json!(["shop.example"]));
            let door = if was_https { "web" } else { "websecure" };
            assert_eq!(site["listeners"], json!([door]));
            assert!(
                p.notes
                    .join("; ")
                    .contains("store.example stays on listener")
            );
        }
    }

    /// Each listener that one of the routes comes to is named, with its
    /// address, and no plan that adds one says that the site stays.
    #[test]
    fn what_a_route_gains_is_named() {
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("web2", "198.51.100.7:80", "http"),
            ("tls", "203.0.113.7:443", "https"),
            ("tls2", "198.51.100.7:443", "https"),
            ("in", "10.0.0.1:80", "http"),
            ("in-tls", "10.0.0.1:443", "https"),
        ]);
        let new = shop(&d, false).unwrap();
        assert!(!new.notes.join("; ").contains("until now"));
        // Not inside, by its operator's hand.
        let there = moved(&new.document, [&["web", "web2"], &[], &["web2"]]);
        let p = shop(&there, true).unwrap();
        validates(&p.document);
        assert_eq!(
            places(&p.document),
            [
                vec!["tls", "tls2"],
                vec!["web", "web2"],
                vec!["web2", "tls2"]
            ]
        );
        let of = |what: &str| {
            let mut notes = p.notes.iter().filter(|n| n.contains(what));
            notes.find(|n| n.contains("listener tls")).unwrap()
        };
        let site = of("shop.example is served");
        for l in ["tls (203.0.113.7:443)", "tls2 (198.51.100.7:443)"] {
            assert!(site.contains(l), "{site}");
        }
        let alias = of("route domain-shop-example-alias");
        assert!(alias.contains("tls2 (198.51.100.7:443)"), "{alias}");
        assert!(!alias.contains("tls (203.0.113.7:443)"), "{alias}");
        assert!(!p.notes.join("; ").contains("stays where it was"));
        // Planned once more nothing comes to it.
        let same = shop(&p.document, true).unwrap();
        assert_eq!(same.document, p.document);
        let said = same.notes.join("; ");
        assert!(
            said.contains("stays where it was, on listener tls and tls2 alone"),
            "{said}"
        );
    }

    /// A site inside that is to lead to another website does so inside, and
    /// its redirects outside stay what they were.
    #[test]
    fn a_site_inside_leads_elsewhere_from_there() {
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("websecure", "203.0.113.7:443", "https"),
            ("in", "10.0.0.1:8080", "http"),
            ("in-tls", "10.0.0.1:8443", "https"),
        ]);
        let new = shop(&d, true).unwrap().document;
        let there = moved(&new, [&["in-tls"], &["web"], &["web", "websecure"]]);
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        away.redirect_to = Some("new.example".into());
        let gone = plan(&there, &away).unwrap();
        validates(&gone.document);
        assert_eq!(
            places(&gone.document),
            [vec!["in-tls", "in"], vec!["web"], vec!["web", "websecure"]]
        );
        for (id, of) in [("-to-https", "action"), ("-alias", "middlewares")] {
            let id = format!("domain-shop-example{id}");
            assert_eq!(route(&gone.document, &id)[of], route(&there, &id)[of]);
        }
        assert_eq!(plan(&gone.document, &away).unwrap().document, gone.document);
        // And back: each name is answered wherever it was.
        let back = shop(&gone.document, true).unwrap();
        validates(&back.document);
        assert_eq!(
            places(&back.document),
            [
                vec!["in-tls"],
                vec!["web", "in"],
                vec!["web", "websecure", "in-tls", "in"]
            ]
        );
    }

    /// HTTPS on every address is for everybody. A site that only those inside
    /// come to, that is kept from a listener, or that was taken off HTTPS by
    /// hand is not put there.
    #[test]
    fn https_on_every_address_is_not_for_a_site_inside() {
        let refused = |there: &Value, on: &str, because: &str| {
            validates(there);
            let e = shop(there, true).unwrap_err();
            let on = format!("listener {on} alone");
            for part in [&on, "websecure (", because, "by hand"] {
                assert!(e.contains(part), "{e}");
            }
            // Without HTTPS it is planned as ever, and stays.
            let p = shop(there, false).unwrap();
            assert_eq!(places(&p.document)[0], places(there)[0]);
        };
        for (every, inside) in [
            ("0.0.0.0:443", "127.0.0.1:80"),
            ("0.0.0.0:443", "10.0.0.1:80"),
            ("[::]:443", "[fd00::1]:80"),
            ("[::]:443", "[fe80::1]:80"),
        ] {
            let d = listening(&[("websecure", every, "https"), ("local", inside, "http")]);
            let d = certified(d);
            // It had HTTPS, with its other name left somewhere or not at all.
            let had = shop(&d, true).unwrap().document;
            for alias in [&["local"][..], &["websecure"], &[]] {
                refused(&moved(&had, [&["local"], &[], alias]), "local", "HTTPS");
            }
            // It never had: nobody wanted it outside so far either.
            let never = shop(&d, false).unwrap().document;
            let ip = inside.trim_end_matches(":80").trim_matches(['[', ']']);
            refused(&never, "local", ip);
            refused(&moved(&never, [&["local"], &[], &[]]), "local", ip);
        }
        // Plain HTTP on another port is a place it is kept from as well.
        for one in ["10.0.0.1:80", "203.0.113.7:80"] {
            let d = certified(listening(&[
                ("web", "0.0.0.0:8080", "http"),
                ("websecure", "0.0.0.0:443", "https"),
                ("one", one, "http"),
            ]));
            for https in [true, false] {
                let d = shop(&d, https).unwrap().document;
                for alias in [&["one"][..], &["web"], &[]] {
                    let there = moved(&d, [&["one"], &[], alias]);
                    refused(&there, "one", "web (0.0.0.0:8080)");
                }
            }
        }
        // Outside too, who took it off HTTPS did so for a reason. Its
        // redirects say that it was there.
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("websecure", "0.0.0.0:443", "https"),
        ]);
        let had = shop(&d, true).unwrap().document;
        for [to_https, alias] in [
            [&[][..], &["web"][..]],
            [&[], &["websecure"]],
            [&["web"], &[]],
        ] {
            let mut there = moved(&had, [&["web"], to_https, alias]);
            for r in there["routes"].as_array_mut().unwrap() {
                // (Not both on one listener for the same name.)
                if r["id"] == "domain-shop-example-to-https" {
                    r["path_prefix"] = json!("/to-https");
                }
            }
            refused(&there, "web", "had HTTPS");
        }
        // Planned without HTTPS since, nothing says so any more.
        let there = shop(&had, false).unwrap().document;
        assert_eq!(places(&there)[0], ["web"]);
        assert_eq!(
            places(&shop(&there, true).unwrap().document)[0],
            ["websecure"]
        );
    }

    /// Port 443 is where visitors come for HTTPS, also of a machine on which
    /// nothing listens on port 80.
    #[test]
    fn a_site_on_another_port_is_not_put_on_port_443() {
        for ip in ["203.0.113.7", "0.0.0.0"] {
            let at = [443, 8080, 8443].map(|port| format!("{ip}:{port}"));
            let all = [
                ("websecure", at[0].as_str(), "https"),
                ("in", at[1].as_str(), "http"),
                ("in-tls", at[2].as_str(), "https"),
            ];
            let d = certified(listening(&all[..2]));
            let new = shop(&d, true).unwrap().document;
            let without = shop(&d, false).unwrap().document;
            for alias in [&["in"][..], &["websecure"], &[]] {
                for new in [&new, &without] {
                    let there = moved(new, [&["in"], &[], alias]);
                    validates(&there);
                    let e = shop(&there, true).unwrap_err();
                    let secure = format!("websecure ({})", at[0]);
                    for part in ["listener in alone", &secure, "by hand"] {
                        assert!(e.contains(part), "{ip} {alias:?}: {e}");
                    }
                }
            }
            // Another one for HTTPS is the one that is meant.
            let new = shop(&listening(&all), true).unwrap().document;
            let there = moved(&new, [&["in"], &[], &["in"]]);
            let p = shop(&there, true).unwrap();
            validates(&p.document);
            assert_eq!(
                places(&p.document),
                [vec!["in-tls"], vec!["in"], vec!["in", "in-tls"]]
            );
        }
    }

    /// `d` with `host` added to these of the site's routes: 0 serves it, 1
    /// leads to HTTPS, 2 is that of www.
    fn with_host(d: &Value, routes: &[usize], host: &str) -> Value {
        let mut d = d.clone();
        let ids = route_ids("domain-shop-example");
        for r in d["routes"].as_array_mut().unwrap() {
            if routes.iter().any(|n| r["id"] == ids[*n].as_str()) {
                r["hosts"].as_array_mut().unwrap().push(json!(host));
            }
        }
        validates(&d);
        d
    }

    /// The routes for hosts that were set apart from the site.
    fn apart(d: &Value) -> Vec<Value> {
        let id = |r: &Value| r["id"].as_str().unwrap().to_owned();
        let all = list(d, "routes").filter(|r| id(r).starts_with("domain-shop-example-more"));
        all.cloned().collect()
    }

    /// `doc()` with an upstream of another tenant too.
    fn two_tenants() -> Value {
        let mut d = doc();
        d["upstreams"].as_array_mut().unwrap().push(json!({
            "id": "app2", "tenant": "t2", "targets": [{"address": "10.0.0.9:80"}]}));
        d
    }

    /// Hosts that stay behind go to another tenant with their site: one host
    /// cannot be of two, nor a route of another one than its upstream.
    #[test]
    fn added_hosts_go_to_another_tenant_with_their_site() {
        let new = shop(&two_tenants(), true).unwrap().document;
        let to = |https: bool, canonical, upstream: bool| {
            let mut r = first_site("shop.example", "10.0.0.5:80");
            (r.https, r.canonical) = (https, canonical);
            if upstream {
                (r.target, r.upstream) = (None, Some("app2".into()));
            } else {
                r.tenant = Some("t2".into());
            }
            r
        };
        let of = |d: &Value| -> Vec<String> {
            let all = list(d, "routes").filter(|r| r["id"] != "other");
            all.map(|r| r["tenant"].as_str().unwrap().to_owned())
                .collect()
        };
        for (routes, host, r) in [
            (
                &[0, 1][..],
                "store.example",
                to(false, Canonical::Auto, true),
            ),
            (&[2], "shop.test", to(true, Canonical::None, false)),
            (&[1], "*.shop.example", to(false, Canonical::Auto, true)),
        ] {
            let there = with_host(&new, routes, host);
            let was = places_of(&there, host);
            let moves = |from: &Value| {
                let p = plan(from, &r).unwrap();
                validates(&p.document);
                assert_eq!(places_of(&p.document, host), was, "{host}");
                assert!(of(&p.document).iter().all(|t| t == "t2"), "{host}");
                assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
                p
            };
            moves(&there);
            // The same when an earlier plan set them apart.
            let mut before = r.clone();
            (before.upstream, before.tenant) = (None, None);
            before.target = Some("10.0.0.5:80".into());
            let before = plan(&there, &before).unwrap().document;
            assert!(of(&before).iter().all(|t| t == "t"), "{host}");
            assert_eq!(apart(&before).len(), routes.len());
            let said = moves(&before).notes.join("; ");
            for r in apart(&before) {
                let id = r["id"].as_str().unwrap();
                let along = format!("{host} goes along with shop.example, by route {id}");
                assert!(said.contains(&along), "{said}");
            }
        }
    }

    /// A site stays with its tenant unless another is asked for: an unused
    /// upstream of its name does not draw it to its own. A redirect that its
    /// operator gave to another tenant is not taken from that, and goes along
    /// again when the site comes there too.
    #[test]
    fn a_site_stays_with_its_tenant() {
        let id = "domain-shop-example";
        let mut r = first_site("shop.example", "10.0.0.5:80");
        let mut there = plan(&two_tenants(), &r).unwrap().document;
        let left = item(&there, "upstreams", id).unwrap();
        assert_eq!(left["tenant"], "t");
        (r.target, r.upstream) = (None, Some("app2".into()));
        there = plan(&there, &r).unwrap().document;
        assert_eq!(item(&there, "upstreams", id), None);
        there["upstreams"].as_array_mut().unwrap().push(left);
        validates(&there);
        (r.target, r.upstream) = (Some("10.0.0.6:80".into()), None);
        let p = plan(&there, &r).unwrap();
        validates(&p.document);
        assert_eq!(route(&p.document, id)["tenant"], "t2", "{:?}", p.notes);

        there["routes"].as_array_mut().unwrap().push(json!({
            "id": "domain-shop-example-more", "tenant": "t", "listeners": ["websecure"],
            "hosts": ["shop.test"], "action": {"type": "forward", "upstream": id},
            "middlewares": {"redirect": {"to": "http://shop.example"}}}));
        validates(&there);
        let more = "domain-shop-example-more";
        let p = plan(&there, &r).unwrap();
        validates(&p.document);
        assert_eq!(route(&p.document, more), route(&there, more));
        r.tenant = Some("t".into());
        let p = plan(&there, &r).unwrap();
        validates(&p.document);
        let more = route(&p.document, more);
        assert_eq!(
            more["middlewares"]["redirect"]["to"],
            "https://shop.example"
        );
        assert_eq!(plan(&p.document, &r).unwrap().document, p.document);
    }

    /// What its operator made of such a route since is no longer the site's:
    /// it stays with whom it is, and so does the redirect beside it.
    #[test]
    fn a_host_that_became_another_site_is_left_alone() {
        let new = shop(&two_tenants(), true).unwrap().document;
        let theirs = |routes: &[usize]| {
            let there = with_host(&new, routes, "store.example");
            let mut there = shop(&there, false).unwrap().document;
            assert_eq!(apart(&there).len(), routes.len());
            for r in there["routes"].as_array_mut().unwrap() {
                if r["id"] == "domain-shop-example-more" {
                    assert_eq!(r["action"]["type"], "forward");
                    r["action"]["upstream"] = json!("app");
                }
            }
            validates(&there);
            there
        };
        let mut r = first_site("shop.example", "10.0.0.6:80");
        r.https = false;
        let there = theirs(&[0, 1]);
        for tenant in [None, Some("t2".to_owned())] {
            r.tenant = tenant;
            let p = plan(&there, &r).unwrap();
            validates(&p.document);
            assert_eq!(apart(&p.document), apart(&there));
            let said = p.notes.join("; ");
            assert!(!said.contains("store.example"), "{said}");
        }
        // Where both have the name, it is said which route is in the way.
        let both = with_host(&theirs(&[0]), &[0], "store.example");
        let e = plan(&both, &r).unwrap_err();
        for part in ["route domain-shop-example-more ", "store.example", "t2"] {
            assert!(e.contains(part), "{e}");
        }
        r.tenant = None;
        validates(&plan(&both, &r).unwrap().document);
    }

    /// What only looks like a part of the site is left as it is: another site
    /// whose name gives it the id of a route that was set apart, and a host
    /// whose route serves something else by its operator's hand.
    #[test]
    fn another_application_is_not_changed_with_the_site() {
        let id = "domain-shop-example-more";
        let to = |name: &str, upstream: &str| {
            let mut r = first_site(name, "3000");
            (r.target, r.upstream) = (None, Some(upstream.into()));
            r.canonical = Canonical::None;
            r
        };
        let there = plan(&two_tenants(), &to("shop.example", "app")).unwrap();
        let there = plan(&there.document, &to("shop.example.more", "app")).unwrap();
        let other = route(&there.document, id);
        assert_eq!(other["hosts"], json!(["shop.example.more"]));
        let p = plan(&there.document, &to("shop.example", "app2")).unwrap();
        validates(&p.document);
        assert_eq!(route(&p.document, id), other);
        let said = p.notes.join("; ");
        assert!(!said.contains("shop.example.more"), "{said}");

        let there = shop(&two_tenants(), true).unwrap().document;
        let mut there = with_host(&there, &[2], "shop.test");
        for r in there["routes"].as_array_mut().unwrap() {
            if r["id"] == "domain-shop-example-alias" {
                r["action"]["upstream"] = json!("app");
                r["middlewares"] = json!({"compress": true});
            }
        }
        validates(&there);
        let p = plan(&there, &to("shop.example", "app2")).unwrap();
        validates(&p.document);
        let own = route(&p.document, id);
        assert_eq!(own["hosts"], json!(["shop.test"]));
        assert_eq!(own["action"]["upstream"], "app");
        assert_eq!(own["tenant"], "t");
    }

    /// A host that was set apart is one of the site's still: it stays where
    /// it is served, and leads where the site does.
    #[test]
    fn added_hosts_lead_where_their_site_does() {
        // (With HTTPS before, so that there are certificates.)
        let new = shop(&doc(), true).unwrap().document;
        let new = shop(&new, false).unwrap().document;
        let there = with_host(&new, &[0], "store.example");
        let there = with_host(&there, &[2], "shop.test");
        let to = |target: Option<&str>, elsewhere: Option<&str>, https: bool| {
            let mut r = first_site("shop.example", "3000");
            r.canonical = Canonical::None;
            (r.target, r.redirect_to) = (target.map(Into::into), elsewhere.map(Into::into));
            r.https = https;
            r
        };
        // One leaves its route, whose site goes to HTTPS, and one loses it.
        let first = to(Some("10.0.0.5:80"), None, true);
        let there = plan(&there, &first).unwrap().document;
        assert_eq!(apart(&there).len(), 2);
        let of = |d: &Value, host: &str| -> Value {
            let mut all = apart(d).into_iter();
            all.find(|r| r["hosts"] == json!([host])).unwrap()
        };
        let mut now = there.clone();
        for r in [
            to(Some("10.0.0.6:80"), None, true),
            to(Some("/srv/shop"), None, true),
            to(None, Some("new.example"), true),
            to(None, Some("new.example/moved"), true),
            to(Some("10.0.0.7:80, 10.0.0.8:80"), None, false),
            first,
        ] {
            let p = plan(&now, &r).unwrap();
            validates(&p.document);
            let said = p.notes.join("; ");
            let site = route(&p.document, "domain-shop-example");
            let store = of(&p.document, "store.example");
            assert_eq!(store["action"], site["action"], "{r:?}");
            assert_eq!(store["middlewares"], site["middlewares"], "{r:?}");
            assert_eq!(store["listeners"], json!(["web"]));
            let id = store["id"].as_str().unwrap();
            let along = format!("store.example goes along with shop.example, by route {id}");
            assert!(said.contains(&along), "{said}");
            // The one of the other name leads to the site, by its scheme.
            let test = of(&p.document, "shop.test");
            let scheme = if r.https { "https" } else { "http" };
            assert_eq!(
                test["middlewares"]["redirect"]["to"],
                format!("{scheme}://shop.example")
            );
            assert_eq!(test["listeners"], json!(["web"]));
            // No upstream is left behind, or made for the site alone.
            let own = strs_ids(&p.document["upstreams"]).filter(|id| *id != "app");
            let has_one = r.target.as_ref().is_some_and(|t| t.contains(':'));
            assert_eq!(own.count(), usize::from(has_one), "{r:?}");
            let same = plan(&p.document, &r).unwrap();
            assert_eq!(same.document, p.document);
            let said = same.notes.join("; ");
            assert!(!said.contains("goes along"), "{said}");
            now = p.document;
        }
        // All the way round, nothing is left of any of it.
        let sorted = |d: &Value| {
            let mut all: Vec<Value> = list(d, "routes").cloned().collect();
            all.sort_by_key(|r| r["id"].as_str().unwrap().to_owned());
            (all, d["upstreams"].clone())
        };
        assert_eq!(sorted(&now), sorted(&there));
    }

    /// One outside does not get what a site inside is given, nor one that has
    /// not the same rules any more. It is said where it leads.
    #[test]
    fn a_host_outside_does_not_get_what_the_site_inside_gets() {
        let new = inside_and_outside(["10.0.0.1:8080", "10.0.0.1:8443"]);
        let new = shop(&new, false).unwrap().document;
        assert_eq!(places(&new)[0], ["web", "in"]);
        let there = with_host(&new, &[0], "store.example");
        let there = shop(&there, true).unwrap().document;
        let id = "domain-shop-example-more";
        assert_eq!(on(&there, id), ["web", "in"]);
        let with = |on: &[&str], more: &[&str], rules: Value| {
            let mut d = moved(&there, [on, &["in"], &["web", "websecure"]]);
            for r in d["routes"].as_array_mut().unwrap() {
                if r["id"] == "domain-shop-example" && !rules.is_null() {
                    r["middlewares"] = rules.clone();
                }
                if r["id"] == id {
                    r["listeners"] = json!(more);
                }
            }
            validates(&d);
            d
        };
        let allow = json!({"ip_allowlist": ["10.0.0.0/8"]});
        let stays = "store.example does not go along with shop.example: route domain-shop-example-more still leads to 10.0.0.5:80";
        let mut to = first_site("shop.example", "10.0.0.6:80");
        for (there, goes) in [
            // The site was taken inside, and this was left outside.
            (with(&["in-tls"], &["web", "in"], Value::Null), false),
            (with(&["in-tls"], &["web"], Value::Null), false),
            (with(&["in-tls"], &["in"], Value::Null), true),
            // Outside, everybody has the site.
            (with(&["websecure"], &["web"], Value::Null), true),
            // It asks something of its visitors now, and this does not.
            (with(&["websecure"], &["web"], allow), false),
        ] {
            for tenant in [None, Some("t2")] {
                to.tenant = tenant.map(Into::into);
                let p = plan(&there, &to).unwrap();
                validates(&p.document);
                let said = p.notes.join("; ");
                let store = route(&p.document, id);
                let lead = leads_to(&p.document, store);
                assert_eq!(on(&p.document, id), on(&there, id));
                let site = route(&p.document, "domain-shop-example");
                assert_eq!(leads_to(&p.document, site), "10.0.0.6:80");
                if goes {
                    assert_eq!(lead, "10.0.0.6:80", "{said}");
                    assert_eq!(store["tenant"], site["tenant"]);
                    continue;
                }
                assert_eq!(*store, *route(&there, id));
                assert_eq!(lead, "10.0.0.5:80", "{said}");
                let of = tenant.map_or("", |_| " for tenant t");
                let stays = format!("{stays}{of}");
                assert!(p.notes.contains(&stays), "{said}");
                // Said once: from then on it is not where the site is.
                let said = plan(&p.document, &to).unwrap().notes.join("; ");
                assert!(!said.contains("store.example"), "{said}");
            }
        }
        // To the same address, but for another tenant.
        let there = with(&["in-tls"], &["web"], Value::Null);
        to.target = Some("10.0.0.5:80".into());
        let p = plan(&there, &to).unwrap();
        validates(&p.document);
        assert_eq!(*route(&p.document, id), *route(&there, id));
        assert!(p.notes.contains(&format!("{stays} for tenant t")));
        let said = plan(&p.document, &to).unwrap().notes.join("; ");
        assert!(!said.contains("store.example"), "{said}");
    }

    /// The redirect to HTTPS was all that answered on some listeners: which
    /// ones are without the site when it goes is said.
    #[test]
    fn a_listener_without_the_site_is_named() {
        let d = listening(&[
            ("web", "0.0.0.0:80", "http"),
            ("websecure", "0.0.0.0:443", "https"),
            ("alt", "0.0.0.0:8080", "http"),
        ]);
        let with = shop(&d, true).unwrap();
        assert_eq!(places(&with.document)[1], ["web", "alt"]);
        let without = shop(&with.document, false).unwrap();
        validates(&without.document);
        assert_eq!(
            places(&without.document),
            [vec!["web"], vec![], vec!["web", "alt"]]
        );
        let lost = |p: &Plan| -> Vec<String> {
            let any = p.notes.iter().filter(|n| n.contains("any more"));
            any.filter(|n| n.contains(" listener ")).cloned().collect()
        };
        let [note] = &lost(&without)[..] else {
            panic!("{:?}", without.notes);
        };
        for part in ["shop.example ", "alt (0.0.0.0:8080)", "redirect to HTTPS"] {
            assert!(note.contains(part), "{note}");
        }
        assert!(!note.contains("web (") && !note.contains("www."), "{note}");
        // Not of a new site, of one that gets HTTPS, or a second time.
        for p in [
            with,
            shop(&d, false).unwrap(),
            shop(&without.document, true).unwrap(),
            shop(&without.document, false).unwrap(),
        ] {
            assert_eq!(lost(&p), [""; 0], "{:?}", p.notes);
        }
    }

    /// Nobody is told to add a listener where the same plan puts the site on
    /// one that is for that address.
    #[test]
    fn what_a_site_has_at_an_address_is_not_missed_there() {
        let web = ("web", "0.0.0.0:80", "http");
        let alt = ("alt", "0.0.0.0:8080", "http");
        let websecure = ("websecure", "0.0.0.0:443", "https");
        for (all, https, site) in [
            (&[web, alt, websecure][..], true, "websecure"),
            // One for all addresses is for this one too.
            (
                &[web, ("alt", "10.0.0.1:8080", "http"), websecure],
                true,
                "websecure",
            ),
            // One that comes with the plan is there as well.
            (&[web, alt], true, "websecure"),
            (
                &[web, ("alt", "0.0.0.0:8443", "https"), websecure],
                false,
                "web",
            ),
        ] {
            // (Without HTTPS first, unless it is to go.)
            let there = shop(&listening(all), !https).unwrap().document;
            assert_eq!(places(&there)[0].len(), 2);
            let p = shop(&there, https).unwrap();
            validates(&p.document);
            assert_eq!(places(&p.document)[0], [site]);
            let said = p.notes.join("; ");
            assert!(!said.contains(" beside listener "), "{said}");
            assert!(!said.contains("by hand"), "{said}");
        }
        // At another address there is none.
        let d = listening(&[
            ("web", "203.0.113.7:80", "http"),
            ("websecure", "203.0.113.7:443", "https"),
            ("alt", "10.0.0.1:8080", "http"),
        ]);
        let there = shop(&d, false).unwrap().document;
        let said = shop(&there, true).unwrap().notes.join("; ");
        assert!(
            said.contains("no HTTPS beside listener alt (10.0.0.1:8080)"),
            "{said}"
        );
    }

    /// One that leaves a listener does not stay, though it comes to none.
    #[test]
    fn a_site_that_only_loses_a_listener_does_not_stay_where_it_was() {
        let there = inside_and_outside(["10.0.0.1:80", "10.0.0.1:443"]);
        let there = moved(&there, [&["in", "in-tls"], &[], &["in", "in-tls"]]);
        validates(&there);
        let p = shop(&there, false).unwrap();
        assert_eq!(places(&p.document)[0], ["in"]);
        let said = p.notes.join("; ");
        assert!(
            said.contains("shop.example is not served by HTTPS any more"),
            "{said}"
        );
        assert!(!said.contains("stays where it was"), "{said}");
        // The next time it does.
        let said = shop(&p.document, false).unwrap().notes.join("; ");
        assert!(
            said.contains("stays where it was, on listener in alone"),
            "{said}"
        );
    }

    /// A redirect that was turned off is on again where nothing else would
    /// answer: that is said, and nothing of its being off is left over.
    #[test]
    fn a_redirect_that_was_off_is_said_to_be_on_again() {
        let id = "domain-shop-example-alias";
        let new = inside_and_outside(["10.0.0.1:8080", "10.0.0.1:8443"]);
        let new = moved(&new, [&["in-tls"], &["in"], &["web", "websecure"]]);
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        away.redirect_to = Some("new.example".into());
        for (off, left) in [
            (json!(["redirect"]), Value::Null),
            (json!(["ip_allowlist", "redirect"]), json!(["ip_allowlist"])),
        ] {
            let mut there = new.clone();
            for r in there["routes"].as_array_mut().unwrap() {
                if r["id"] == id {
                    r["middlewares"]["disabled"] = off.clone();
                    r["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]);
                }
            }
            validates(&there);
            let p = plan(&there, &away).unwrap();
            validates(&p.document);
            let alias = route(&p.document, id);
            assert_eq!(alias["middlewares"]["disabled"], left);
            let to = &alias["middlewares"]["redirect"]["to"];
            assert_eq!(*to, "https://shop.example");
            assert_eq!(plan(&p.document, &away).unwrap().document, p.document);
            let said = p.notes.join("; ");
            assert!(
                said.contains(&format!("the redirect of route {id} is on again")),
                "{said}"
            );
            let kept = p.notes.iter().find(|n| n.contains("keeps what was set"));
            let kept = kept.map(String::as_str).unwrap_or_default();
            assert_eq!(kept.contains("disabled"), !left.is_null(), "{said}");
            // It was not turned on where it was not off.
            let said = plan(&p.document, &away).unwrap().notes.join("; ");
            assert!(!said.contains("on again"), "{said}");
        }
    }

    /// A name is served no more only when no route has it: one that keeps it
    /// on some listeners is gone from the others, and those are named.
    #[test]
    fn a_name_that_another_route_keeps_is_not_said_to_be_gone() {
        let new = inside_and_outside(["10.0.0.1:8080", "10.0.0.1:8443"]);
        let there = moved(&new, [&["in-tls"], &["in"], &["web", "websecure"]]);
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        away.redirect_to = Some("new.example".into());
        let gone = plan(&there, &away).unwrap().document;
        let www = "www.shop.example";
        assert_eq!(places_of(&gone, www), ["in", "in-tls", "web", "websecure"]);
        let mut r = first_site("shop.example", "10.0.0.5:80");
        r.canonical = Canonical::None;
        let p = plan(&gone, &r).unwrap();
        validates(&p.document);
        assert_eq!(places_of(&p.document, www), ["in-tls"]);
        let said = p.notes.join("; ");
        assert!(!said.contains("not served any more"), "{said}");
        let mut notes = p.notes.iter();
        let note = notes
            .find(|n| n.starts_with(www) && n.contains("any more"))
            .unwrap_or_else(|| panic!("{said}"));
        for l in ["in (10.0.0.1:8080)", "web (203.0.113.7:80)", "websecure ("] {
            assert!(note.contains(l), "{note}");
        }
        assert!(!note.contains("in-tls"), "{note}");
        assert!(!note.contains("redirect to HTTPS"), "{note}");
        // With no route left it is.
        let p = plan(&new, &r).unwrap();
        assert_eq!(places_of(&p.document, www), [""; 0]);
        let said = p.notes.join("; ");
        assert!(
            said.contains("www.shop.example: not served any more"),
            "{said}"
        );
        // Not so where a wildcard has it: something else answers from now on.
        let mut wide = new.clone();
        wide["routes"].as_array_mut().unwrap().push(json!({
            "id": "wide", "tenant": "t", "listeners": ["web"], "hosts": ["*.shop.example"],
            "action": {"type": "forward", "upstream": "app"}}));
        validates(&wide);
        let p = plan(&wide, &r).unwrap();
        validates(&p.document);
        let said = p.notes.join("; ");
        assert!(!said.contains("not served any more"), "{said}");
        let own = "www.shop.example has no route of its own on listener web (203.0.113.7:80) and ";
        assert!(said.contains(own), "{said}");
    }

    /// The same numbers on every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 40).unwrap() % n
        }

        /// Each of `all` with a chance of one in two.
        fn some<'a>(&mut self, all: &[&'a Listener]) -> Vec<&'a str> {
            let mut some = all.to_vec();
            some.retain(|_| self.below(2) == 0);
            some.iter().map(|l| l.name.as_str()).collect()
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    struct Listener {
        name: String,
        at: SocketAddr,
        protocol: String,
    }

    impl Listener {
        /// Whether it is for who comes to `ip`, unless another is for that
        /// address alone.
        fn is_for(&self, ip: &str) -> bool {
            let at = self.at.ip().to_string();
            at == ip || at == "::" || at == "0.0.0.0" && !ip.contains(':')
        }

        fn is_usual(&self) -> bool {
            [80, 443].contains(&self.at.port())
        }
    }

    impl std::fmt::Display for Listener {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} ({})", self.name, self.at)
        }
    }

    /// What listens on a machine, and who of those who come to it gets where.
    #[derive(Debug)]
    struct Machine(Vec<Listener>);

    impl Machine {
        fn read(d: &Value) -> Self {
            let text = |v: &Value| v.as_str().unwrap().to_owned();
            let one = |l: &Value| Listener {
                name: text(&l["name"]),
                at: text(&l["address"]).parse().unwrap(),
                protocol: text(&l["protocol"]),
            };
            Self(list(d, "listeners").map(one).collect())
        }

        fn by_chance(dice: &mut Dice) -> Self {
            let ips = [
                "203.0.113.7",
                "10.0.0.1",
                "0.0.0.0",
                "[::]",
                "[2001:db8::7]",
            ];
            // (So many of ten addresses have it.)
            let kinds = [
                (80, "http", 6),
                (443, "https", 6),
                (443, "tcp", 1),
                (8080, "http", 4),
                (8443, "https", 4),
                (8081, "http", 1),
                (9443, "https", 1),
            ];
            let first = dice.below(ips.len());
            let mut all: Vec<Listener> = Vec::new();
            for n in 0..=dice.below(3) {
                for (port, protocol, often) in kinds {
                    let at = format!("{}:{port}", ips[(first + n) % ips.len()]);
                    let at: SocketAddr = at.parse().unwrap();
                    if dice.below(10) < often && all.iter().all(|l| l.at != at) {
                        all.push(Listener {
                            name: format!("l{}", all.len()),
                            at,
                            protocol: protocol.to_owned(),
                        });
                    }
                }
            }
            for i in (1..all.len()).rev() {
                all.swap(i, dice.below(i + 1));
            }
            Self(all)
        }

        fn document(&self) -> Value {
            let texts: Vec<[String; 3]> = (self.0.iter())
                .map(|l| [l.name.clone(), l.at.to_string(), l.protocol.clone()])
                .collect();
            let all: Vec<(&str, &str, &str)> = (texts.iter())
                .map(|[name, at, protocol]| (name.as_str(), at.as_str(), protocol.as_str()))
                .collect();
            listening(&all)
        }

        fn of(&self, protocol: &str) -> Vec<&Listener> {
            self.0.iter().filter(|l| l.protocol == protocol).collect()
        }

        fn named(&self, names: &[impl AsRef<str>]) -> Vec<&Listener> {
            let named = |name: &str| self.0.iter().find(|l| l.name == name).unwrap();
            names.iter().map(|name| named(name.as_ref())).collect()
        }

        /// The one that a connection to `port` of `ip` gets to: the one for
        /// the very address, or else one for all addresses.
        fn gets(&self, ip: &str, port: u16) -> Option<&Listener> {
            let every = ["0.0.0.0", "::"].into_iter();
            let every = every.filter(|every| !ip.contains(':') || *every == "::");
            std::iter::once(ip).chain(every).find_map(|ip| {
                let at = SocketAddr::new(ip.parse().unwrap(), port);
                self.0.iter().find(|l| l.at == at)
            })
        }

        /// Whether visitors come to it by themselves: on port 80, or on port
        /// 443 where that has plain HTTP for them.
        fn is_visited(&self, l: &Listener) -> bool {
            let plain = |l: &Listener| l.protocol == "http";
            let mut come = COME_TO.iter().filter(|ip| self.gets(ip, 443) == Some(l));
            l.at.port() == 80 && plain(l)
                || l.protocol == "https" && come.any(|ip| self.gets(ip, 80).is_some_and(plain))
        }

        /// Whether `new` is the only one of its protocol at the address of
        /// one of `was`, those on port 80 and 443 aside.
        fn is_the_only_one_beside(&self, new: &Listener, was: &[&Listener]) -> bool {
            let same = |of: &Listener, l: &Listener| {
                let ips = [of.at.ip(), l.at.ip()].map(|ip| ip.to_string());
                ips[0] == ips[1] || ips == ["::", "0.0.0.0"]
            };
            was.iter().any(|of| {
                let mut there = self.of(&new.protocol);
                there.retain(|l| same(of, l) && !l.is_usual());
                there == [new]
            })
        }

        /// Whether each of those who come to `l` finds a site that is on
        /// `site`: on port 80 or 443, or on another port if they came to such
        /// a one.
        fn finds(&self, l: &Listener, site: &[&Listener]) -> bool {
            let mut come = COME_TO
                .iter()
                .filter(|ip| self.gets(ip, l.at.port()) == Some(l));
            come.all(|ip| {
                site.iter().any(|on| {
                    let port = on.at.port();
                    self.gets(ip, port) == Some(on) && (on.is_usual() || !l.is_usual())
                })
            })
        }
    }

    /// The addresses that a listener may have for itself, and one more of each
    /// family.
    const COME_TO: [&str; 5] = [
        "203.0.113.7",
        "10.0.0.1",
        "2001:db8::7",
        "198.51.100.9",
        "2001:db8::9",
    ];

    /// Where a site was before a plan.
    struct Was<'a> {
        on: Vec<&'a Listener>,
        /// Whether its redirects say that it had HTTPS.
        by_https: bool,
    }

    impl<'a> Was<'a> {
        fn read(d: &Value, machine: &'a Machine) -> Self {
            let to_https = |r: &Value| {
                r["middlewares"]["redirect"]["to"] == "https://shop.example"
                    || r["action"]["type"] == "redirect_https"
                        && strs(&r["hosts"]).any(|h| h == "shop.example")
            };
            Self {
                on: machine.named(&places(d)[0]),
                by_https: list(d, "routes").any(to_https),
            }
        }

        /// Whether it may come to the listener `to`: judged by who gets it
        /// there, of those who come to these addresses. `says_every`: the
        /// notes say that this is for every address.
        fn may_come(&self, to: &Listener, now: &Machine, says_every: bool) -> bool {
            let (other, here, there) = match to.protocol.as_str() {
                "https" => ("http", 443, 80),
                _ => ("https", 80, 443),
            };
            let mut from = self.on.clone();
            from.retain(|l| l.protocol == other);
            if to.at.port() != here {
                from.retain(|l| !now.is_visited(l));
                return now.is_the_only_one_beside(to, &from) && now.finds(to, &self.on);
            }
            let mut come = COME_TO.iter().filter(|ip| now.gets(ip, here) == Some(to));
            // They got it before, on the other of the two ports.
            if come.all(|ip| now.gets(ip, there).is_some_and(|l| from.contains(&l))) {
                return true;
            }
            // Or some of them did and everyone may have it: who comes to any
            // that there is for plain HTTP could come to it, visitors from
            // outside did, and nobody took it off HTTPS.
            let had = |l: &&Listener| from.contains(l) || now.finds(l, &self.on);
            let mut on_80 = from.clone();
            on_80.retain(|l| l.at.port() == 80);
            let beside = |l: &&Listener| {
                let mut come = COME_TO.iter().filter(|ip| now.gets(ip, 80) == Some(l));
                come.any(|ip| now.gets(ip, 443) == Some(to))
            };
            let outside = |l: &&Listener| l.at.ip().to_string() != "10.0.0.1";
            to.protocol == "https"
                && says_every
                && !self.by_https
                && now.of("http").iter().all(had)
                && on_80.iter().any(beside)
                && on_80.iter().any(outside)
        }
    }

    /// Whatever listens, and wherever its operator put the three routes of a
    /// site: planned again they come to no place where the site was not but
    /// for those above, the notes name these, and the same plan once more
    /// changes nothing.
    #[test]
    fn a_site_comes_to_no_other_place_by_chance() {
        let asked = |https: bool, elsewhere: bool| {
            let mut r = first_site("shop.example", "10.0.0.5:80");
            if elsewhere {
                r.target = None;
                r.redirect_to = Some("new.example".into());
            }
            r.https = https;
            r
        };
        let each = [(false, false), (true, false), (false, true), (true, true)];
        let (mut planned, mut gained, mut refused) = (0, 0, 0);
        for seed in 1..=2_000u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let machine = Machine::by_chance(&mut dice);
            let (plain, secure) = (machine.of("http"), machine.of("https"));
            if plain.is_empty() {
                continue;
            }
            let d = machine.document();
            // A new site is always accepted, but where nothing is for HTTPS
            // and nothing can be made for it.
            let free = !machine.of("tcp").iter().any(|l| l.at.port() == 443);
            let usual = free && plain.iter().any(|l| l.at.port() == 80);
            for (https, elsewhere) in each {
                if https && !usual && secure.is_empty() {
                    continue;
                }
                let r = asked(https, elsewhere);
                let new = plan(&d, &r).unwrap_or_else(|e| panic!("{e}\n{machine:#?}"));
                let same = plan(&new.document, &r).unwrap();
                assert_eq!(same.document, new.document, "{machine:#?}");
            }

            let routable = [&plain[..], &secure].concat();
            let Ok(new) = shop(&d, !secure.is_empty() && dice.below(3) > 0) else {
                continue;
            };
            let mut site = dice.some(&routable);
            if site.is_empty() {
                site.push(&routable[dice.below(routable.len())].name);
            }
            let there = [site, dice.some(&plain), dice.some(&routable)];
            let mut there = moved(&new.document, [&there[0], &there[1], &there[2]]);
            let added = ["site.test", "plain.test", "alias.test"];
            for (id, host) in route_ids("domain-shop-example").iter().zip(added) {
                let routes = there["routes"].as_array_mut().unwrap().iter_mut();
                for r in routes.filter(|r| r["id"] == id.as_str()) {
                    r["hosts"].as_array_mut().unwrap().push(json!(host));
                }
            }
            // (No redirect to HTTPS where there is none.)
            let was = places(&there).map(|names| machine.named(&names));
            let before = Was::read(&there, &machine);
            for (https, elsewhere) in each {
                let r = asked(https, elsewhere);
                let about = format!("HTTPS: {https}, elsewhere: {elsewhere}, was {was:#?}");
                let about = format!("{about}\nof {machine:#?}");
                let kind = if https { "https" } else { "http" };
                let p = match plan(&there, &r) {
                    Ok(p) => p,
                    Err(e) => {
                        // Never where nothing had to change.
                        assert!(was[0].iter().any(|l| l.protocol != kind), "{e}\n{about}");
                        for part in ["shop.example is served on listener", "by hand"] {
                            assert!(e.contains(part), "{e}\n{about}");
                        }
                        // And only where there is none for its visitors.
                        let front = was[0].iter().any(|l| machine.is_visited(l));
                        let mut could = machine.of(kind);
                        could.retain(|l| !front || l.is_usual());
                        could.retain(|l| before.may_come(l, &machine, true));
                        assert!(could.is_empty(), "{could:?}\n{e}\n{about}");
                        refused += 1;
                        continue;
                    }
                };
                planned += 1;
                let said = p.notes.join("\n");
                let about = format!("{said}\n{about}");
                let machine = Machine::read(&p.document);
                let now = places(&p.document).map(|names| machine.named(&names));
                let [site, to_https, alias] = [0, 1, 2].map(|i| {
                    let new = now[i].iter().filter(|l| !was[i].contains(l));
                    new.copied().collect::<Vec<_>>()
                });
                let says_every = said.contains("listens on every address");
                let may = |l: &Listener| before.may_come(l, &machine, says_every);

                // What serves it, or leads all of its visitors away.
                assert!(now[0].iter().any(|l| l.protocol == kind), "{about}");
                for l in &site {
                    assert!(may(l), "{l:?}\n{about}");
                }
                if !elsewhere {
                    assert!(now[0].iter().all(|l| l.protocol == kind), "{about}");
                }
                if !elsewhere && was[0].iter().all(|l| l.protocol == kind) {
                    assert_eq!(now[0], was[0], "{about}");
                }
                // Where visitors come to it by themselves, it is on one of the
                // usual ports afterwards too, or where it was for them already.
                let front: Vec<&Listener> = (was[0].iter().copied())
                    .filter(|l| machine.is_visited(l))
                    .collect();
                let still = |l: &Listener| {
                    let mut ips = front.iter().map(|l| l.at.ip().to_string());
                    l.is_usual() || was[0].contains(&l) && ips.any(|ip| l.is_for(&ip))
                };
                assert!(
                    front.is_empty() || now[0].iter().any(|l| still(l)),
                    "{about}"
                );
                // The redirects stay, but for places where the site answers
                // for their names itself. New ones are beside it, and the one
                // to HTTPS comes to where the site was by plain HTTP.
                let is_left = |i: usize| {
                    let mut left = was[i].clone();
                    left.retain(|l| https || l.protocol == kind);
                    left.retain(|l| !elsewhere || !now[0].contains(l));
                    left
                };
                let mut redirected = is_left(1);
                for l in was[0].iter().filter(|l| l.protocol == "http") {
                    if !now[0].contains(l) && !redirected.contains(l) {
                        redirected.push(l);
                    }
                }
                if !https {
                    assert!(now[1].is_empty(), "{about}");
                } else if !was[1].is_empty() {
                    assert_eq!(now[1], redirected, "{about}");
                } else {
                    assert!(redirected.iter().all(|l| now[1].contains(l)), "{about}");
                }
                assert!(is_left(2).iter().all(|l| now[2].contains(l)), "{about}");
                let beside = |l: &Listener| was[0].contains(&l) || now[0].contains(&l) || may(l);
                for l in [&to_https[..], &alias].concat() {
                    assert!(beside(l), "{l:?}\n{about}");
                }
                // One that stays goes with the site alone, and only from a
                // place where it was too.
                if was[2].iter().any(|l| https || l.protocol == kind) {
                    let mut left = was[0].clone();
                    left.retain(|l| l.protocol != kind && was[2].contains(l));
                    let from = |l: &Listener| {
                        let mut come = COME_TO.iter().filter(|ip| l.is_for(ip));
                        come.any(|ip| left.iter().any(|left| left.is_for(ip)))
                    };
                    for l in &alias {
                        assert!(site.contains(l) && from(l), "{l:?}\n{about}");
                    }
                }

                // Hosts that its operator added are where they were.
                for host in added {
                    let before = places_of(&there, host);
                    assert_eq!(places_of(&p.document, host), before, "{host}\n{about}");
                }

                // The notes name what each has come to, as its place or as
                // one where the site was not.
                let mut more = site;
                let others = [(to_https, &was[1]), (alias, &was[2])];
                more.extend((others.into_iter()).flat_map(|(new, was_on)| {
                    let new = new.into_iter();
                    new.filter(|l| !was_on.is_empty() || !was[0].contains(l))
                }));
                for l in &more {
                    assert!(said.contains(&l.to_string()), "{l}\n{about}");
                }
                let stays = more.is_empty() && now[0] == was[0];
                assert!(stays || !said.contains("stays where it was"), "{about}");
                // They name where one of its names is not answered any more,
                // and ask for no listener where it has one.
                for name in ["shop.example", "www.shop.example"] {
                    let has = places_of(&p.document, name);
                    let mut lost = machine.named(&places_of(&there, name));
                    lost.retain(|l| !has.contains(&l.name) && (https || l.protocol == "http"));
                    let line = format!("{name} has no route of its own on listener ");
                    let line = said.lines().find(|l| l.starts_with(&line));
                    assert_eq!(line.is_some(), !lost.is_empty(), "{name}\n{about}");
                    for l in lost {
                        assert!(line.unwrap().contains(&l.to_string()), "{l}\n{about}");
                    }
                }
                let of_kind: Vec<&Listener> = (now[0].iter().copied())
                    .filter(|l| l.protocol == kind)
                    .collect();
                for l in was[0].iter().filter(|l| machine.finds(l, &of_kind)) {
                    let asks = format!("beside listener {l}:");
                    assert!(!said.contains(&asks), "{asks}\n{about}");
                }
                gained += usize::from(!more.is_empty());
                let same = plan(&p.document, &r).unwrap();
                assert_eq!(same.document, p.document, "{about}");
            }
        }
        // (Each often enough to say something.)
        let counts = [planned, gained, refused];
        assert!(counts.iter().all(|n| *n > 500), "{counts:?}");
    }

    /// Hosts that an operator may add to a site.
    const HOSTS: [&str; 4] = [
        "store.example",
        "shop.test",
        "*.shop.example",
        "a.shop.example",
    ];

    /// `d` after its operator changed one of the routes of shop.example. (It
    /// may not be valid.)
    fn by_hand(dice: &mut Dice, d: &Value, machine: &Machine) -> Value {
        let mut d = d.clone();
        let its = |r: &Value| r["id"].as_str().unwrap().starts_with("domain-shop-example");
        let all = d["routes"].as_array_mut().unwrap();
        let its: Vec<usize> = (0..all.len()).filter(|n| its(&all[*n])).collect();
        if its.is_empty() {
            return d;
        }
        let n = its[dice.below(its.len())];
        let to_https = all[n]["action"]["type"] == "redirect_https";
        let r = &mut all[n];
        match dice.below(12) {
            0..=2 => {
                let mut on = machine.of("http");
                on.extend(machine.of("https").into_iter().filter(|_| !to_https));
                r["listeners"] = json!(dice.some(&on));
            }
            3..=5 => {
                let host = json!(HOSTS[dice.below(HOSTS.len())]);
                r["hosts"].as_array_mut().unwrap().push(host);
            }
            6 => r["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]),
            7 => r["path_prefix"] = json!("/x"),
            8 if r["middlewares"]["redirect"].is_object() => {
                r["middlewares"]["disabled"] = json!(["redirect"]);
            }
            9 => r["middlewares"]["redirect"] = json!({"to": "https://mine.example"}),
            10 if !to_https => {
                let (app, tenant) = [("app", "t"), ("app2", "t2")][dice.below(2)];
                r["action"] = json!({"type": "forward", "upstream": app});
                r["tenant"] = json!(tenant);
            }
            11 if r["id"] != "domain-shop-example" => {
                all.remove(n);
            }
            _ => {}
        }
        d
    }

    /// One plan after another, with what an operator does by hand in between:
    /// what is not refused is valid, the hosts that were added stay where they
    /// are and lead where the site does, or the notes say that they do not,
    /// and nobody is served what the site comes to serve who did not have it.
    #[test]
    fn added_hosts_go_along_by_chance() {
        let id = "domain-shop-example";
        let is_apart = |r: &Value| {
            r["id"]
                .as_str()
                .unwrap()
                .starts_with("domain-shop-example-more")
        };
        let is_valid = |d: &Value| {
            ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes()).is_ok()
        };
        let answers =
            |r: &Value| r["action"]["type"] != "redirect_https" && topology::away(r).is_none();
        let (mut planned, mut along, mut behind, mut refused) = (0, 0, 0, 0);
        for seed in 1..=600u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let machine = Machine::by_chance(&mut dice);
            if machine.of("http").is_empty() || machine.of("https").is_empty() {
                continue;
            }
            let mut d = certified(machine.document());
            let app2 =
                json!({"id": "app2", "tenant": "t2", "targets": [{"address": "10.0.0.9:80"}]});
            d["upstreams"].as_array_mut().unwrap().push(app2);
            for _ in 0..8 {
                let machine = Machine::read(&d);
                for _ in 0..dice.below(4) {
                    let changed = by_hand(&mut dice, &d, &machine);
                    if is_valid(&changed) {
                        d = changed;
                    }
                }

                let https = dice.below(3) > 0;
                let mut r = first_site("shop.example", "10.0.0.5:80");
                r.https = https;
                match dice.below(6) {
                    0 => r.target = Some("10.0.0.6:80".into()),
                    1 => r.target = Some("/srv/www".into()),
                    2 => (r.target, r.upstream) = (None, Some("app".into())),
                    3 => (r.target, r.upstream) = (None, Some("app2".into())),
                    4 => (r.target, r.redirect_to) = (None, Some("new.example".into())),
                    _ => {}
                }
                if r.upstream.is_none() {
                    r.tenant =
                        [None, None, Some("t"), Some("t2")][dice.below(4)].map(str::to_owned);
                }
                if dice.below(3) == 0 {
                    r.canonical = Canonical::None;
                }
                let about = format!("{r:?}\nof {d:#}");
                let p = match plan(&d, &r) {
                    Ok(p) => p,
                    Err(e) => {
                        let known = ["is served on listener", "cannot be in tenant"];
                        assert!(known.iter().any(|k| e.contains(k)), "{e}\n{about}");
                        refused += 1;
                        continue;
                    }
                };
                planned += 1;
                let said = p.notes.join("\n");
                let about = format!("{said}\n{about}\nto {:#}", p.document);
                let checked = p.document.to_string();
                let checked = ployrix_gateway_config::GatewayConfig::from_json(checked.as_bytes());
                assert!(checked.is_ok(), "{}\n{about}", checked.unwrap_err());
                let same = plan(&p.document, &r).unwrap();
                assert_eq!(same.document, p.document, "{about}");
                assert!(!same.notes.join("\n").contains(" along"), "{about}");
                for host in HOSTS {
                    let before = places_of(&d, host);
                    assert_eq!(places_of(&p.document, host), before, "{host}\n{about}");
                }

                if let Some(old) = item(&d, "routes", id) {
                    let before = Was::read(&d, &machine);
                    let machine = Machine::read(&p.document);
                    let site = route(&p.document, id);
                    let every = said.contains("listens on every address");
                    for l in machine.named(&on(&p.document, id)) {
                        let had = before.on.contains(&l) || before.may_come(l, &machine, every);
                        assert!(had, "{l}\n{about}");
                    }
                    let place = |d: &Value, r: &Value| leads_to(d, r);
                    let is_said = |what: &str| said.lines().any(|l| l.contains(what));
                    for r in list(&p.document, "routes").filter(|r| is_apart(r)) {
                        let more = r["id"].as_str().unwrap();
                        let was = item(&d, "routes", more);
                        along += usize::from(is_said(&format!(
                            " along with shop.example, by route {more}"
                        )));
                        // What it serves now it did before, or all of its visitors
                        // could have it from the site.
                        let with_it = answers(r) && r["action"] == site["action"];
                        if with_it && was.as_ref().is_some_and(|was| *was != *r) {
                            for l in machine.named(&on(&p.document, more)) {
                                assert!(machine.finds(l, &before.on), "{l} {more}\n{about}");
                            }
                        }
                        // One that led where the site did does so still, or is named.
                        let Some(was) = was.filter(|was| answers(was)) else {
                            continue;
                        };
                        if place(&d, &was) == place(&d, &old)
                            && place(&p.document, r) != place(&p.document, site)
                        {
                            let stays = format!(
                                " not go along with shop.example: route {more} still leads to "
                            );
                            assert!(is_said(&stays), "{more}\n{about}");
                            behind += 1;
                        }
                    }
                }
                d = p.document;
            }
        }
        let counts = [planned, along, behind, refused];
        assert!(counts.iter().all(|n| *n > 50), "{counts:?}");
    }

    /// A route of the wizard's name that became another site's is not taken
    /// away with this one's.
    #[test]
    fn a_route_of_another_site_is_not_taken_away() {
        let mut r = req(Canonical::Www);
        let mut there = plan(&doc(), &r).unwrap().document;
        for x in there["routes"].as_array_mut().unwrap() {
            if x["id"] == "domain-www-example-com-alias" {
                x["hosts"] = json!(["shop.test"]);
            }
        }
        validates(&there);
        r.canonical = Canonical::None;
        r.domain = "www.example.com".into();
        let ids: Vec<Value> = (list(&plan(&there, &r).unwrap().document, "routes"))
            .filter(|x| x["hosts"] == json!(["shop.test"]))
            .map(|x| x["id"].clone())
            .collect();
        assert_eq!(ids, [json!("domain-www-example-com-alias")]);
    }

    /// A site that leads away and back again has its rules all the time, and
    /// nothing is left of where it led.
    #[test]
    fn a_site_leads_to_another_and_back_with_its_rules() {
        let there = a_site_in_use();
        let mut away = first_site("shop.example", "3000");
        away.target = None;
        away.redirect_to = Some("new.example".into());
        let gone = plan(&there, &away).unwrap();
        validates(&gone.document);
        assert!(gone.notes[0].ends_with("(until now: 10.0.0.5:80 and 10.0.0.6:80)"));
        let id = "domain-shop-example";
        let site = route(&gone.document, id);
        assert_eq!(site["middlewares"]["ip_allowlist"], json!(["10.0.0.0/8"]));
        assert_eq!(site["middlewares"]["redirect"]["to"], "https://new.example");
        // Turned off by hand, it would answer 404.
        let mut off = gone.document.clone();
        let at = |d: &Value| {
            let mut all = list(d, "routes");
            all.position(|r| r["id"] == id).unwrap()
        };
        let n = at(&off);
        off["routes"][n]["middlewares"]["disabled"] = json!(["redirect", "ip_allowlist"]);
        let on = plan(&off, &away).unwrap();
        validates(&on.document);
        assert_eq!(
            route(&on.document, id)["middlewares"]["disabled"],
            json!(["ip_allowlist"])
        );

        for (to, keep) in [("new.example", Some(Keep::None)), ("new.example/x", None)] {
            away.redirect_to = Some(to.into());
            away.keep = keep;
            let one = plan(&gone.document, &away).unwrap();
            validates(&one.document);
            let site = route(&one.document, id);
            assert_eq!(site["action"]["type"], "redirect");
            assert!(site["middlewares"].get("redirect").is_none(), "{site}");
            assert_eq!(site["middlewares"]["ip_allowlist"], json!(["10.0.0.0/8"]));
            assert!(one.notes[0].ends_with("(until now: https://new.example/…)"));
        }
        // Whatever became of the redirect by hand, nothing is left to name it.
        let mut odd = gone.document.clone();
        odd["routes"][n]["middlewares"]["order"] = json!(["redirect", "ip_allowlist"]);
        validates(&odd);
        let to_app = first_site("shop.example", "10.0.0.5:80, 10.0.0.6:80");
        for (from, order) in [(&odd, json!(["ip_allowlist"])), (&off, Value::Null)] {
            let p = plan(from, &to_app).unwrap();
            validates(&p.document);
            assert_eq!(route(&p.document, id)["middlewares"]["order"], order);
        }
        assert!(
            plan(&off, &to_app).unwrap().notes[0].ends_with("(until now: status 404 for everyone)"),
            "it was turned off"
        );
        let back = plan(&gone.document, &to_app).unwrap();
        validates(&back.document);
        let site = route(&back.document, id);
        assert_eq!(site["action"]["type"], "forward");
        assert!(site["middlewares"].get("redirect").is_none(), "{site}");
        assert_eq!(site["middlewares"]["ip_allowlist"], json!(["10.0.0.0/8"]));
        assert!(
            !back
                .notes
                .iter()
                .any(|n| n.contains("keeps") && n.contains("redirect")),
            "{:?}",
            back.notes
        );
        // One that its operator set beside an application stays, and is said.
        let mut own = there.clone();
        let n = at(&own);
        own["routes"][n]["middlewares"]["redirect"] = json!({"to": "https://mine.example"});
        // Leading the domain elsewhere takes its place, and says that too.
        let mut to_new = first_site("shop.example", "3000");
        to_new.target = None;
        to_new.redirect_to = Some("new.example".into());
        let p = plan(&own, &to_new).unwrap();
        let said = p.notes.join("; ");
        assert!(
            said.contains("https://mine.example that was set on"),
            "{said}"
        );
        let p = plan(&own, &first_site("shop.example", "10.0.0.7:80")).unwrap();
        assert_eq!(
            route(&p.document, id)["middlewares"]["redirect"]["to"],
            "https://mine.example"
        );
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("keeps") && n.contains("redirect")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn what_a_new_site_is_not_covered_by_is_said() {
        let mut d = doc();
        d["routes"].as_array_mut().unwrap().push(json!({
            "id": "inside", "tenant": "t", "listeners": ["websecure"], "hosts": ["*.example.com"],
            "middlewares": {"ip_allowlist": ["10.0.0.0/8"], "compress": true,
                            "client_certificate": {"ca": "x"}, "disabled": ["client_certificate"]},
            "action": {"type": "forward", "upstream": "app"}}));
        let said = |d: &Value, name: &str| {
            let p = plan(d, &first_site(name, "3000")).unwrap();
            p.notes.join("; ")
        };
        let new = said(&d, "crm.example.com");
        assert!(
            new.contains("crm.example.com is not under the rules of route inside for *.example.com any more (ip_allowlist): set them on route domain-crm-example-com too"),
            "{new}"
        );
        // Not for a name it is not about, one without rules, or a second run.
        assert!(!said(&d, "example.com").contains("not under the rules"));
        let there = plan(&d, &first_site("crm.example.com", "3000")).unwrap();
        assert!(!said(&there.document, "crm.example.com").contains("not under the rules"));
        d["routes"][1]["middlewares"] = json!({"compress": true});
        assert!(!said(&d, "crm.example.com").contains("not under the rules"));

        // HTTPS that a site loses, and a name.
        let there = a_site_in_use();
        let mut r = first_site("shop.example", "3000");
        r.https = false;
        r.canonical = Canonical::None;
        let p = plan(&there, &r).unwrap();
        validates(&p.document);
        let said = p.notes.join("; ");
        assert!(
            said.contains("shop.example is not served by HTTPS any more"),
            "{said}"
        );
        assert!(
            said.contains("www.shop.example: not served any more"),
            "{said}"
        );
    }

    #[test]
    fn who_gives_certificates_is_chosen_once() {
        let acme = |email: &str, staging: bool| NewAcme {
            agree_to_terms: true,
            email: email.into(),
            staging,
        };
        let mut r = first_site("shop.example", "3000");
        r.acme = Some(acme("ops@shop.example", true));
        let said = |d: &Value, r: &Request| plan(d, r).unwrap().notes.join("; ");
        let there = doc();
        let notes = said(&there, &r);
        assert!(
            notes.contains("come from https://acme.test/dir, not from the test"),
            "{notes}"
        );
        assert!(
            notes.contains("ops@shop.example is not added to acme.contact"),
            "{notes}"
        );
        // Those for tests are not taken for real ones later.
        let mut there = plan(&new_installation(), &r).unwrap().document;
        assert_eq!(there["acme"]["contact"], json!(["mailto:ops@shop.example"]));
        r.domain = "blog.example".into();
        r.acme = None;
        let notes = said(&there, &r);
        assert!(notes.contains("browsers do not trust them"), "{notes}");
        there["acme"]["directory_url"] = json!(LETS_ENCRYPT);
        r.acme = Some(acme(" MAILTO:ops@shop.example", false));
        let notes = said(&there, &r);
        assert!(!notes.contains("acme"), "{notes}");
        for bad in [
            "ops",
            "ops@",
            "@shop.example",
            "a b@shop.example",
            "ops@localhost",
        ] {
            r.acme = Some(acme(bad, false));
            for d in [&there, &new_installation()] {
                let e = plan(d, &r).unwrap_err();
                assert!(e.contains("is not an e-mail address"), "{bad}: {e}");
            }
        }
    }

    #[test]
    fn the_name_that_was_typed_is_the_one_that_serves() {
        let of = |typed: &str| names(typed, Canonical::Auto).unwrap();
        let both = |a: &str, b: &str| (a.to_owned(), Some(b.to_owned()));
        assert_eq!(of("example.com"), both("example.com", "www.example.com"));
        assert_eq!(
            of("www.example.com"),
            both("www.example.com", "example.com")
        );
        assert_eq!(
            of("example.com.tr"),
            both("example.com.tr", "www.example.com.tr")
        );
        assert_eq!(
            of("www.example.co.uk"),
            both("www.example.co.uk", "example.co.uk")
        );
        // A name below a domain has no twin.
        for alone in [
            "app.example.com",
            "www.app.example.com",
            "a.b.example.com.tr",
            "x.de.com",
        ] {
            assert_eq!(of(alone), (alone.to_owned(), None));
        }
        // As people paste it.
        assert_eq!(of(" https://Example.COM/ ").0, "example.com");
        assert_eq!(of("çiçek.example").0, "xn--iek-1lab.example");
        for bad in [
            "https://example.com/shop",
            "example.com:8080",
            "10.0.0.1",
            "",
        ] {
            assert!(names(bad, Canonical::Auto).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_application_can_be_named_by_its_port() {
        let of = |t: &str| targets(t).unwrap().join(" ");
        assert_eq!(of("3000"), "127.0.0.1:3000");
        assert_eq!(of("localhost:3000"), "127.0.0.1:3000");
        assert_eq!(of("http://10.0.0.5:8080/"), "10.0.0.5:8080");
        assert_eq!(of("http://app"), "app:80");
        assert_eq!(of("10.0.0.5"), "10.0.0.5:80");
        assert_eq!(of("app.internal"), "app.internal:80");
        assert_eq!(of("https://app.internal:8443"), "https://app.internal:8443");
        assert_eq!(of("unix:/run/app.sock"), "unix:/run/app.sock");
        assert_eq!(of("[::1]:3000"), "[::1]:3000");
        assert_eq!(of("a:1, b:2\nc:3"), "a:1 b:2 c:3");
        assert_eq!(of("HTTP://app:80 HTTPS://App"), "app:80 https://App:443");
        for bad in ["", " , ", "app", "0", "70000", "a:1 a:1", "http://app/api"] {
            assert!(targets(bad).is_err(), "{bad}");
        }
        // A password is not shown again.
        for bad in [
            "https://me:s3cret@app",
            "http://me:s3cret@app/x",
            "10.0.0.5:80, me:s3,cret@app:80",
        ] {
            let e = targets(bad).unwrap_err();
            assert!(
                e.contains("no") && !e.contains("s3") && !e.contains("cret"),
                "{e}"
            );
        }
        assert_eq!(of("unix:/run/a@b.sock"), "unix:/run/a@b.sock");
    }

    #[test]
    fn the_gateway_is_not_its_own_application() {
        let d = new_installation();
        // Port 443 is the one this plan opens.
        for itself in ["80", "443", "localhost:80", "10.0.0.5:9000, 127.0.0.1:80"] {
            let why = plan(&d, &first_site("example.com", itself)).unwrap_err();
            assert!(why.contains("is this gateway itself"), "{itself}: {why}");
        }
        for (this_machine, says) in [("localhost", "localhost"), ("http://127.0.0.1/", "http")] {
            let why = plan(&d, &first_site("example.com", this_machine)).unwrap_err();
            assert!(
                why.starts_with(says) && why.contains("give the port"),
                "{why}"
            );
        }
        for another in ["10.0.0.5", "10.0.0.5:443", "3000"] {
            plan(&d, &first_site("example.com", another)).unwrap();
        }
        // A listener on one address leaves the others to applications.
        let mut one = d.clone();
        one["listeners"][0]["address"] = json!("10.0.0.5:80");
        plan(&one, &first_site("example.com", "80")).unwrap();
        let why = plan(&one, &first_site("example.com", "10.0.0.5")).unwrap_err();
        assert!(why.contains("is this gateway itself"), "{why}");
    }

    #[test]
    fn this_machine_may_be_a_container() {
        let of = |target: &str| in_a_container(&first_site("example.com", target));
        let said = of("3000").unwrap();
        assert!(said.contains("host.docker.internal:3000"), "{said}");
        assert!(of("10.0.0.5:80, https://127.0.0.1:8443").is_some());
        assert_eq!(of("10.0.0.5:3000"), None);
        assert_eq!(of("app:3000"), None);
        let upstream = Request {
            target: None,
            ..first_site("example.com", "")
        };
        assert_eq!(in_a_container(&upstream), None);
    }

    #[test]
    fn a_new_site_never_joins_the_panel() {
        let mut d = new_installation();
        d["upstreams"] = json!([{"id": "ployrix-admin-panel", "tenant": "system",
                                 "targets": [{"address": "127.0.0.1:9000"}]}]);
        d["routes"] = json!([{"id": "ployrix-admin-panel", "tenant": "system",
                              "listeners": ["web"], "hosts": ["panel.example.com"],
                              "action": {"type": "forward", "upstream": "ployrix-admin-panel"}}]);
        let d = plan(&d, &first_site("example.com", "3000"))
            .unwrap()
            .document;
        validates(&d);
        assert_eq!(route(&d, "domain-example-com")["tenant"], "default");
        assert_eq!(d["upstreams"][1]["tenant"], "default");
    }

    #[test]
    fn a_certificate_that_is_there_is_used() {
        // From a file, for every name one level below the domain.
        let mut d = new_installation();
        d["listeners"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}));
        d["certificates"] = json!([{"name": "wild", "hosts": ["*.example.com"],
                                    "cert_path": "/etc/tls/a.pem", "key_path": "/etc/tls/a.key"}]);
        let mut r = first_site("app.example.com", "3000");
        r.acme = None;
        let p = plan(&d, &r).unwrap();
        assert!(
            p.document.get("acme").is_none(),
            "nothing to ask an authority for"
        );
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("certificate wild, already there"))
        );
        // It does not reach the domain itself.
        r.domain = "example.com".into();
        assert!(plan(&d, &r).unwrap_err().contains("terms of service"));
        r.acme = first_site("x.y", "1").acme;
        let p = plan(&d, &r).unwrap();
        assert_eq!(
            p.document["acme"]["certificates"][0]["hosts"],
            json!(["example.com"])
        );

        // What was set in the wizard's own entry stays.
        let mut d = plan(&new_installation(), &first_site("example.com", "3000"))
            .unwrap()
            .document;
        d["acme"]["certificates"][0]["challenge"] = json!("tls-alpn-01");
        r.canonical = Canonical::None;
        let own = &plan(&d, &r).unwrap().document["acme"]["certificates"][0];
        assert_eq!(own["hosts"], json!(["example.com"]));
        assert_eq!(own["challenge"], "tls-alpn-01");
    }

    /// DNS that has `known` names, at these addresses.
    fn dns(known: &'static [(&'static str, &'static str)]) -> Resolver {
        Resolver::custom(move |host, _| async move {
            let found = known.iter().filter(|(name, _)| *name == host);
            let found: Vec<IpAddr> = found.map(|(_, ip)| ip.parse().unwrap()).collect();
            if found.is_empty() {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            Ok(found)
        })
    }

    #[tokio::test]
    async fn a_twin_that_dns_does_not_have_is_left_out() {
        let base = first_site("example.com", "3000");
        let only_one = dns(&[("example.com", "203.0.113.7")]);
        let mut r = base.clone();
        let mut asked = Dns::ask(&r, &only_one).await.unwrap();
        let said = asked
            .without_missing_twin(&mut r, &new_installation())
            .expect("left out");
        assert!(said.starts_with("www.example.com has no address"), "{said}");
        let p = plan(&new_installation(), &r).unwrap();
        assert_eq!(p.names, ["example.com"]);
        assert!(asked.warnings(&p.document, true).is_empty());

        // Asked for by name it stays, with a warning.
        let mut r = base.clone();
        r.canonical = Canonical::Apex;
        let mut asked = Dns::ask(&r, &only_one).await.unwrap();
        assert!(
            asked
                .without_missing_twin(&mut r, &new_installation())
                .is_none()
        );
        let p = plan(&new_installation(), &r).unwrap();
        let warnings = asked.warnings(&p.document, true);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].starts_with("www.example.com has no address"));

        // DNS that has neither yet says nothing about which will be there.
        let mut r = base.clone();
        let mut asked = Dns::ask(&r, &dns(&[])).await.unwrap();
        assert!(
            asked
                .without_missing_twin(&mut r, &new_installation())
                .is_none()
        );
        let p = plan(&new_installation(), &r).unwrap();
        assert_eq!(asked.warnings(&p.document, true).len(), 2);

        // Both there: nothing to say.
        let mut r = base.clone();
        let both = dns(&[
            ("example.com", "203.0.113.7"),
            ("www.example.com", "203.0.113.7"),
        ]);
        let mut asked = Dns::ask(&r, &both).await.unwrap();
        assert!(
            asked
                .without_missing_twin(&mut r, &new_installation())
                .is_none()
        );
        let p = plan(&new_installation(), &r).unwrap();
        assert!(asked.warnings(&p.document, true).is_empty());
    }

    #[tokio::test]
    async fn dns_that_does_not_answer_does_not_say_no() {
        let base = first_site("example.com", "3000");
        let failing = |kind: &'static str| {
            Resolver::custom(move |host, _| async move {
                match (host.as_str(), kind) {
                    ("example.com", _) => Ok(vec!["203.0.113.7".parse().unwrap()]),
                    (_, "") => Err(std::io::ErrorKind::TimedOut.into()),
                    (_, said) => Err(std::io::Error::other(said)),
                }
            })
        };
        for (said, left_out) in [
            ("", false),
            (
                "failed to lookup address information: Temporary failure in name resolution",
                false,
            ),
            ("failed to lookup address information: Try again", false),
            (
                "failed to lookup address information: Name or service not known",
                true,
            ),
            (
                "failed to lookup address information: Name does not resolve",
                true,
            ),
            (
                "failed to lookup address information: nodename nor servname provided, or not known",
                true,
            ),
        ] {
            let mut r = base.clone();
            let mut asked = Dns::ask(&r, &failing(said)).await.unwrap();
            let twin = asked.without_missing_twin(&mut r, &new_installation());
            assert_eq!(twin.is_some(), left_out, "{said}");
            let warnings = asked.warnings(&new_installation(), true);
            assert_eq!(warnings.len(), usize::from(!left_out), "{warnings:?}");
            if !left_out {
                assert!(warnings[0].starts_with("DNS gave no answer about www.example.com"));
            }
        }
        // One that is there already is not taken away for want of an address.
        let there = plan(&new_installation(), &base).unwrap().document;
        let mut r = base.clone();
        let mut asked = Dns::ask(&r, &dns(&[("example.com", "203.0.113.7")]))
            .await
            .unwrap();
        assert_eq!(asked.without_missing_twin(&mut r, &there), None);
        assert_eq!(asked.warnings(&there, true).len(), 1);
    }

    #[tokio::test]
    async fn an_address_nobody_outside_reaches_is_said() {
        for ip in ["10.0.0.4", "127.0.1.1", "fd00::1"] {
            let ip: &'static str = ip;
            let inside = Resolver::custom(move |_, _| async move { Ok(vec![ip.parse().unwrap()]) });
            let r = first_site("app.example.com", "3000");
            let asked = Dns::ask(&r, &inside).await.unwrap();
            let mut doc = plan(&new_installation(), &r).unwrap().document;
            let warnings = asked.warnings(&doc, true);
            assert!(warnings[0].contains(ip), "{warnings:?}");
            // What is inside is the owner's to know.
            let warnings = asked.warnings(&doc, false);
            assert!(!warnings[0].contains(ip), "{warnings:?}");
            assert!(warnings[0].contains("inside a private network"));
            // An authority of one's own reaches it.
            doc["acme"]["directory_url"] = json!("https://ca.internal/directory");
            assert!(asked.warnings(&doc, true).is_empty());
        }
    }
}
