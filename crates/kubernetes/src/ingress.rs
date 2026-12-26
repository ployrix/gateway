//! What an Ingress (`networking.k8s.io/v1`) asks for: hosts, paths and the
//! settings in its annotations. Those of ingress-nginx are known by their
//! names there (`nginx.ingress.kubernetes.io/…`), and the same names work
//! as `ployrix.dev/…`.
//!
//! [`read`] gives all of it or a reason: an Ingress that asks for something
//! the gateway does not do is not served without it. A sign-in or an
//! address list that is silently left out would open what it closes.

use crate::model::*;
use ployrix_gateway_config as gc;
use std::collections::{BTreeMap, BTreeSet};

const OWN: &str = "ployrix.dev/";
const NGINX: &str = "nginx.ingress.kubernetes.io/";
/// The class of an Ingress before `spec.ingressClassName`.
const CLASS: &str = "kubernetes.io/ingress.class";

/// Settings of other controllers: whoever wrote them counts on them.
const OTHERS: [&str; 15] = [
    "alb.ingress.kubernetes.io/",
    "appgw.ingress.kubernetes.io/",
    "haproxy-ingress.github.io/",
    "haproxy.org/",
    "haproxy.router.openshift.io/",
    "ingress.kubernetes.io/",
    "ingress.cilium.io/",
    "konghq.com/",
    "kubernetes.io/ingress.",
    "networking.gke.io/",
    "nginx.com/",
    "nginx.org/",
    "projectcontour.io/",
    "route.openshift.io/",
    "traefik.ingress.kubernetes.io/",
];

/// Settings of ingress-nginx for how it does its work, which change neither
/// who may ask nor what is answered.
const NO_EFFECT: [&str; 35] = [
    "affinity-mode",
    "client-body-buffer-size",
    "connection-proxy-header",
    "enable-access-log",
    "enable-opentelemetry",
    "enable-opentracing",
    "enable-rewrite-log",
    "http2-push-preload",
    "load-balance",
    "opentelemetry-operation-name",
    "opentelemetry-trust-incoming-span",
    "opentracing-operation-name",
    "opentracing-trust-incoming-span",
    "proxy-buffer-size",
    "proxy-buffering",
    "proxy-buffers-number",
    "proxy-busy-buffers-size",
    "proxy-http-version",
    "proxy-max-temp-file-size",
    "proxy-next-upstream",
    "proxy-next-upstream-timeout",
    "proxy-next-upstream-tries",
    "proxy-request-buffering",
    "proxy-send-timeout",
    "service-upstream",
    "session-cookie-change-on-failure",
    "session-cookie-conditional-samesite-none",
    "session-cookie-domain",
    "session-cookie-expires",
    "session-cookie-path",
    "session-cookie-samesite",
    "session-cookie-secure",
    "ssl-ciphers",
    "ssl-prefer-server-ciphers",
    "websocket-services",
];

/// Where certificate authorities look for the proof that a name is ours:
/// over HTTP, before there is a certificate.
const CHALLENGES: &str = "/.well-known/acme-challenge";

/// An Ingress, read.
#[derive(Debug)]
pub(crate) struct Asked {
    /// Paths by host name; [`ANY`] for requests that name none.
    pub hosts: BTreeMap<String, Vec<PathTo>>,
    /// Requests over HTTP go to HTTPS, for names that have it.
    pub redirect: bool,
    /// Also for those that have none: they are not to be served in clear.
    pub force: bool,
    pub extras: Extras,
    /// What cannot be served for the moment.
    pub notes: Vec<String>,
}

/// The host of rules without one.
pub(crate) const ANY: &str = "*";

/// A path and where it leads.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PathTo {
    pub path: String,
    pub exact: bool,
    pub regex: Option<String>,
    pub rewrite: Option<gc::PathRewrite>,
    pub to: To,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum To {
    Service(BackendRef),
    /// To a Service that is not there, or has no such port.
    Nowhere,
    /// To another path of the same host.
    Path(String),
}

impl PathTo {
    /// Whether it is asked for over HTTP whatever the rest is.
    pub(crate) fn is_challenge(&self) -> bool {
        self.regex.is_none()
            && (self.path.strip_prefix(CHALLENGES))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// Settings of all its paths.
#[derive(Debug, Clone, Default)]
pub(crate) struct Extras {
    /// Address lists and the rate limit.
    pub middlewares: gc::Middlewares,
    pub cors: Option<gc::Cors>,
    pub request_headers: BTreeMap<String, String>,
    pub max_body: Option<u64>,
    pub connect_ms: Option<u64>,
    pub read_ms: Option<u64>,
    pub sticky: Option<gc::Sticky>,
    /// What requests that go to the same endpoint have in common.
    pub hash_by: Option<gc::HashBy>,
    pub grpc: bool,
    /// The Services are reached over TLS.
    pub tls: bool,
}

impl Extras {
    pub(crate) fn apply(&self, u: &mut gc::Upstream) {
        if let Some(ms) = self.connect_ms {
            u.timeouts.connect_ms = ms;
        }
        if let Some(ms) = self.read_ms {
            u.timeouts.response_header_ms = ms.min(3_600_000);
            u.timeouts.response_body_idle_ms = ms;
        }
        u.sticky.clone_from(&self.sticky);
        if let Some(by) = &self.hash_by {
            u.balancing = gc::Balancing::ConsistentHash;
            u.hash_by = by.clone();
        }
    }
}

/// The class of an Ingress. One that names none is nobody's: the API server
/// fills in the default class when it is created.
pub(crate) fn class_of(i: &Ingress) -> Option<&str> {
    class(Some(&i.annotations), &i.spec)
}

pub(crate) fn class<'a>(
    annotations: Option<&'a BTreeMap<String, String>>,
    spec: &'a IngressSpec,
) -> Option<&'a str> {
    let named = spec.ingress_class_name.as_deref();
    named.or_else(|| annotations?.get(CLASS).map(String::as_str))
}

/// The host names an Ingress has rules for, in the form routes have them.
pub(crate) fn names(i: &Ingress) -> BTreeSet<String> {
    let hosts = i.spec.rules.iter().filter_map(|r| r.host.as_deref());
    hosts
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// `service` finds one of the Ingress's namespace by its name.
pub(crate) fn read<'a>(
    i: &Ingress,
    service: &dyn Fn(&str) -> Option<&'a Service>,
) -> Result<Asked, String> {
    let set = Settings::of(&i.annotations)?;
    let mut asked = Asked {
        hosts: BTreeMap::new(),
        redirect: set.on("ssl-redirect")?.unwrap_or(true),
        force: false,
        extras: extras(&set)?,
        notes: set.of_no_use(),
    };
    if set.on("force-ssl-redirect")? == Some(true) {
        if i.spec.tls.is_empty() {
            return Err(
                "force-ssl-redirect without spec.tls: nothing would answer over HTTPS".into(),
            );
        }
        (asked.redirect, asked.force) = (true, true);
    }
    let target = set.text("rewrite-target")?;
    let paths = Paths {
        regex: target.is_some() || set.on("use-regex")? == Some(true),
        target,
    };
    let ns = i.meta.namespace.as_str();
    let mut backend = |b: &IngressBackend| backend(ns, b, service, &mut asked.notes);
    for r in &i.spec.rules {
        let host = match r.host.as_deref() {
            None | Some("") => ANY.to_owned(),
            Some(h) => h.to_ascii_lowercase(),
        };
        let of_host = asked.hosts.entry(host).or_default();
        for p in r.http.iter().flat_map(|h| &h.paths) {
            let to = backend(&p.backend)?;
            of_host.push(paths.read(p, to)?);
        }
    }
    if let Some(b) = &i.spec.default_backend {
        let to = backend(b)?;
        let all = paths.read(&IngressPath::default(), to)?;
        asked.hosts.entry(ANY.to_owned()).or_default();
        for of_host in asked.hosts.values_mut() {
            if !of_host.iter().any(PathTo::is_all) {
                of_host.push(all.clone());
            }
        }
    }
    asked.hosts.retain(|_, paths| !paths.is_empty());
    if let Some(root) = set.text("app-root")? {
        for of_host in asked.hosts.values_mut() {
            let first = PathTo {
                path: "/".into(),
                exact: true,
                regex: None,
                rewrite: None,
                to: To::Path(root.to_owned()),
            };
            of_host.retain(|p| !(p.exact && p.path == "/"));
            of_host.insert(0, first);
        }
    }
    asked.notes.sort();
    asked.notes.dedup();
    Ok(asked)
}

/// The hosts and paths of an Ingress that is not served. They answer 503:
/// what it was to close, or to protect in a way the gateway does not know,
/// is not to be reached through another Ingress of the same host. `roughly`:
/// paths that are expressions are those that begin like them.
pub(crate) fn closed(i: &Ingress, roughly: bool) -> BTreeMap<String, Vec<PathTo>> {
    let set = |name: &str| {
        let of = |prefix| i.annotations.get(&format!("{prefix}{name}"));
        of(OWN).or_else(|| of(NGINX)).map(|v| v.trim())
    };
    // A second version of paths another Ingress has.
    if set("canary") == Some("true") {
        return BTreeMap::new();
    }
    let paths = Paths {
        regex: set("rewrite-target").is_some() || set("use-regex") == Some("true"),
        target: None,
    };
    let read = |p: &IngressPath| match paths.read(p, To::Nowhere) {
        Ok(p) if p.regex.is_none() || !roughly => p,
        _ => {
            let path = p.path.as_deref().unwrap_or("/");
            PathTo {
                path: "/".into(),
                exact: false,
                regex: Some(format!("(?i)^{}", literal(path))),
                rewrite: None,
                to: To::Nowhere,
            }
        }
    };
    let mut out: BTreeMap<String, Vec<PathTo>> = BTreeMap::new();
    for r in &i.spec.rules {
        let host = r.host.as_deref().filter(|h| !h.is_empty());
        let host = host.map_or_else(|| ANY.to_owned(), str::to_ascii_lowercase);
        let of_rule = r.http.iter().flat_map(|h| &h.paths).map(read);
        out.entry(host).or_default().extend(of_rule);
    }
    if i.spec.default_backend.is_some() {
        out.entry(ANY.to_owned()).or_default();
        for of_host in out.values_mut() {
            of_host.push(read(&IngressPath::default()));
        }
    }
    out.retain(|_, paths| !paths.is_empty());
    out
}

/// How every path begins that an expression finds from the start.
pub(crate) fn literal(x: &str) -> &str {
    let x = x.trim_start_matches('^');
    let (mut depth, mut class, mut escaped) = (0_u32, false, false);
    for c in x.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '(' if !class => depth += 1,
            ')' if !class => depth = depth.saturating_sub(1),
            // Or something else altogether.
            '|' if !class && depth == 0 => return "/",
            _ => {}
        }
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "/-_~!,:;=@&' ".contains(c);
    let mut end = x.find(|c| !plain(c)).unwrap_or(x.len());
    // Of `/ab?` only `/a` is sure.
    if x[end..].starts_with(['?', '*', '{']) {
        end = end.saturating_sub(1);
    }
    if end == 0 { "/" } else { &x[..end] }
}

fn backend<'a>(
    ns: &str,
    b: &IngressBackend,
    service: &dyn Fn(&str) -> Option<&'a Service>,
    notes: &mut Vec<String>,
) -> Result<To, String> {
    if b.resource.is_some() {
        return Err("backends other than Services (resource) are not supported".into());
    }
    let Some(s) = &b.service else {
        return Err("a path has no backend Service".into());
    };
    let port = match (&s.port.number, s.port.name.as_deref()) {
        (Some(n), _) => Some(*n),
        (None, name) => {
            let service = service(&s.name);
            let name = name.unwrap_or_default();
            let port = service.and_then(|x| x.ports.iter().find(|p| p.name == name));
            if port.is_none() {
                notes.push(match service {
                    None => format!("Service {ns}/{} not found", s.name),
                    Some(_) => format!("Service {ns}/{} has no port '{name}'", s.name),
                });
            }
            port.map(|p| u32::from(p.port))
        }
    };
    Ok(port.map_or(To::Nowhere, |port| {
        To::Service(BackendRef {
            name: s.name.clone(),
            port: Some(port),
            ..BackendRef::default()
        })
    }))
}

/// How the paths of an Ingress are read.
struct Paths<'a> {
    /// They are expressions, as with ingress-nginx: found at the beginning
    /// of the path, in either letter case.
    regex: bool,
    target: Option<&'a str>,
}

impl PathTo {
    fn is_all(&self) -> bool {
        self.path == "/" && !self.exact && self.regex.is_none()
    }
}

impl Paths<'_> {
    fn read(&self, p: &IngressPath, to: To) -> Result<PathTo, String> {
        let path = match p.path.as_deref() {
            None | Some("") => "/",
            Some(p) => p,
        };
        let kind = p.path_type.as_deref().unwrap_or("ImplementationSpecific");
        let exact = match kind {
            "Exact" => true,
            "Prefix" | "ImplementationSpecific" => false,
            other => return Err(format!("path type {other} is not supported")),
        };
        // `/` is every path, whatever it is read as.
        if self.regex && !exact && path != "/" {
            let own = gc::path_regex::PathRegex::check_path(path);
            own.map_err(|e| format!("path {path:?}: {e}"))?;
            let regex = format!("(?i)^(?:{path})");
            return Ok(PathTo {
                path: "/".into(),
                exact: false,
                rewrite: self.rewrite(path, Some(&regex))?,
                regex: Some(regex),
                to,
            });
        }
        if kind == "ImplementationSpecific" && path.contains(['*', '(', '[', '|', '^', '\\']) {
            return Err(format!(
                "path {path:?} looks like a pattern: set the annotation {NGINX}use-regex, or the pathType Prefix or Exact for exactly this path"
            ));
        }
        let trimmed = path.trim_end_matches('/');
        Ok(PathTo {
            path: match (exact, trimmed) {
                (true, _) => path.to_owned(),
                (false, "") => "/".to_owned(),
                (false, p) => p.to_owned(),
            },
            exact,
            regex: None,
            rewrite: self.rewrite("", None)?,
            to,
        })
    }

    /// The path the Service is asked for: `rewrite-target` with its parts
    /// (`$1`) filled in, instead of the whole path.
    fn rewrite(&self, path: &str, regex: Option<&str>) -> Result<Option<gc::PathRewrite>, String> {
        let Some(target) = self.target else {
            return Ok(None);
        };
        let parts = match regex {
            Some(_) => gc::path_regex::parts(path).map_err(|e| format!("path {path:?}: {e}"))?,
            None => 0,
        };
        let (mut with, mut named, mut rest) = (String::new(), false, target);
        while let Some((before, after)) = rest.split_once('$') {
            with.push_str(before);
            let digit = after.chars().next().and_then(|d| d.to_digit(10));
            let Some(n) = digit.filter(|n| *n > 0) else {
                return Err(format!(
                    "rewrite-target {target:?}: only $1 to $9 are supported, not variables of NGINX"
                ));
            };
            // One the path does not have is empty, as with NGINX.
            if n as usize <= parts {
                with.push_str(&format!("${{{n}}}"));
                named = true;
            }
            rest = &after[1..];
        }
        with.push_str(rest);
        Ok(Some(match regex {
            Some(regex) if named => gc::PathRewrite::ReplaceRegex {
                regex: format!("{regex}(?s:.*)$"),
                with,
            },
            _ => gc::PathRewrite::Replace { path: with },
        }))
    }
}

/// The annotations that are settings, by name.
struct Settings<'a>(BTreeMap<&'a str, &'a str>);

/// Those read below.
const KNOWN: [&str; 28] = [
    "affinity",
    "allowlist-source-range",
    "app-root",
    "backend-protocol",
    "cors-allow-credentials",
    "cors-allow-headers",
    "cors-allow-methods",
    "cors-allow-origin",
    "cors-expose-headers",
    "cors-max-age",
    "denylist-source-range",
    "enable-cors",
    "force-ssl-redirect",
    "limit-burst-multiplier",
    "limit-rpm",
    "limit-rps",
    "proxy-body-size",
    "proxy-connect-timeout",
    "proxy-read-timeout",
    "rewrite-target",
    "session-cookie-max-age",
    "session-cookie-name",
    "ssl-redirect",
    "upstream-hash-by",
    "upstream-vhost",
    "use-regex",
    "whitelist-source-range",
    "x-forwarded-prefix",
];

impl<'a> Settings<'a> {
    fn of(annotations: &'a BTreeMap<String, String>) -> Result<Self, String> {
        let mut set = BTreeMap::new();
        let mut others = Vec::new();
        for (key, value) in annotations {
            let value = value.trim();
            if let Some(name) = key.strip_prefix(OWN) {
                set.insert(name, value);
            } else if let Some(name) = key.strip_prefix(NGINX) {
                set.entry(name).or_insert(value);
            } else if key != CLASS && OTHERS.iter().any(|o| key.starts_with(o)) {
                others.push(key.as_str());
            }
        }
        if !others.is_empty() {
            return Err(format!(
                "annotations for another controller, which would have no effect here: {}; remove them, or use the ones of ingress-nginx",
                some(&others)
            ));
        }
        // What is turned off is off here.
        set.retain(|name, value| KNOWN.contains(name) || !matches!(*value, "false" | "off"));
        let unknown: Vec<&str> = (set.keys().copied())
            .filter(|n| !KNOWN.contains(n) && !NO_EFFECT.contains(n))
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "annotations that are not supported, and the Ingress is not served without what they ask for: {}",
                some(&unknown)
            ));
        }
        Ok(Self(set))
    }

    /// What is written and has no effect, though it may be counted on.
    fn of_no_use(&self) -> Vec<String> {
        let told = [
            (
                "ssl-ciphers",
                "the gateway has its own list, of strong ones only",
            ),
            (
                "ssl-prefer-server-ciphers",
                "the gateway chooses among strong ones",
            ),
            ("session-cookie-samesite", "the cookie is SameSite=Lax"),
            (
                "session-cookie-secure",
                "the cookie is Secure wherever it is set over HTTPS",
            ),
        ];
        let there = told.iter().filter(|(name, _)| self.0.contains_key(name));
        there
            .map(|(name, why)| format!("annotation {name} has no effect: {why}"))
            .collect()
    }

    fn text(&self, name: &str) -> Result<Option<&'a str>, String> {
        match self.0.get(name) {
            Some(&"") => Err(format!("annotation {name} is empty")),
            other => Ok(other.copied()),
        }
    }

    fn on(&self, name: &str) -> Result<Option<bool>, String> {
        match self.0.get(name) {
            None => Ok(None),
            Some(&"true") => Ok(Some(true)),
            Some(&"false") => Ok(Some(false)),
            Some(other) => Err(format!(
                "annotation {name}: {other:?} is neither true nor false"
            )),
        }
    }

    fn number(&self, name: &str) -> Result<Option<u32>, String> {
        let Some(v) = self.text(name)? else {
            return Ok(None);
        };
        let n = v.parse().ok().filter(|n| *n > 0);
        n.map(Some)
            .ok_or_else(|| format!("annotation {name}: {v:?} is not a whole number from 1"))
    }

    /// Seconds, as milliseconds.
    fn seconds(&self, name: &str, most: u64) -> Result<Option<u64>, String> {
        let Some(v) = self.text(name)? else {
            return Ok(None);
        };
        let n: Option<u64> = v.strip_suffix('s').unwrap_or(v).parse().ok();
        let ms = n.and_then(|n| n.checked_mul(1_000));
        ms.filter(|ms| (1..=most).contains(ms))
            .map(Some)
            .ok_or_else(|| {
                format!(
                    "annotation {name}: {v:?} is not a number of seconds from 1 to {}",
                    most / 1_000
                )
            })
    }

    fn list(&self, name: &str) -> Result<Option<Vec<String>>, String> {
        let list = self.text(name)?.map(|v| {
            let items = v.split(',').map(str::trim).filter(|s| !s.is_empty());
            items.map(str::to_owned).collect::<Vec<_>>()
        });
        match list {
            Some(l) if l.is_empty() => Err(format!("annotation {name} is empty")),
            other => Ok(other),
        }
    }
}

/// The first few of many names.
fn some(names: &[&str]) -> String {
    let mut out = names.iter().take(8).copied().collect::<Vec<_>>().join(", ");
    if names.len() > 8 {
        out.push_str(&format!(" and {} more", names.len() - 8));
    }
    out
}

fn extras(set: &Settings<'_>) -> Result<Extras, String> {
    let mut e = Extras {
        max_body: set.text("proxy-body-size")?.map(size).transpose()?,
        connect_ms: set.seconds("proxy-connect-timeout", 3_600_000)?,
        read_ms: set.seconds("proxy-read-timeout", 86_400_000)?,
        ..Extras::default()
    };
    let (old, new) = ("whitelist-source-range", "allowlist-source-range");
    let allowed = match (set.list(old)?, set.list(new)?) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!("annotations {old} and {new} say different things"));
        }
        (a, b) => a.or(b),
    };
    e.middlewares.ip_allowlist = allowed.unwrap_or_default();
    // Everybody: no list at all.
    let all = |net: &str| (e.middlewares.ip_allowlist.iter()).any(|n| n == net);
    if all("0.0.0.0/0") && all("::/0") {
        e.middlewares.ip_allowlist.clear();
    }
    e.middlewares.ip_denylist = set.list("denylist-source-range")?.unwrap_or_default();
    let burst = set.number("limit-burst-multiplier")?.unwrap_or(5);
    let limit = match (set.number("limit-rps")?, set.number("limit-rpm")?) {
        (Some(_), Some(_)) => {
            return Err("limit-rps and limit-rpm together are not supported: keep one".into());
        }
        (Some(n), None) => Some((n, 1)),
        (None, Some(n)) => Some((n, 60)),
        (None, None) => None,
    };
    e.middlewares.rate_limit = limit.map(|(average, period_seconds)| gc::RateLimit {
        average,
        burst: average.saturating_mul(burst),
        period_seconds,
        key: gc::RateLimitKey::Ip,
    });
    match set.text("backend-protocol")?.unwrap_or("HTTP") {
        "HTTP" | "AUTO_HTTP" => {}
        "HTTPS" => e.tls = true,
        "GRPC" => e.grpc = true,
        "GRPCS" => (e.grpc, e.tls) = (true, true),
        other => return Err(format!("backend-protocol {other} is not supported")),
    }
    if set.on("enable-cors")? == Some(true) {
        e.cors = Some(cors(set)?);
    }
    e.sticky = match set.text("affinity")? {
        None => None,
        Some("cookie") => Some(gc::Sticky {
            cookie: set.text("session-cookie-name")?.map(str::to_owned),
            max_age_seconds: set.number("session-cookie-max-age")?,
        }),
        Some(other) => return Err(format!("affinity {other} is not supported (cookie is)")),
    };
    e.hash_by = set.text("upstream-hash-by")?.map(hash_by).transpose()?;
    if e.hash_by.is_some() && e.sticky.is_some() {
        return Err("affinity and upstream-hash-by together are not supported: keep one".into());
    }
    for (name, header) in [
        ("upstream-vhost", "host"),
        ("x-forwarded-prefix", "x-forwarded-prefix"),
    ] {
        if let Some(v) = set.text(name)? {
            if v.contains('$') {
                return Err(format!(
                    "annotation {name}: {v:?}: variables of NGINX are not supported"
                ));
            }
            e.request_headers.insert(header.into(), v.to_owned());
        }
    }
    Ok(e)
}

/// The one variable of NGINX that `upstream-hash-by` names.
fn hash_by(s: &str) -> Result<gc::HashBy, String> {
    let of = |prefix: &str| {
        let name = s.strip_prefix('$')?.strip_prefix(prefix)?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        (!name.is_empty() && name.bytes().all(plain)).then(|| name.to_owned())
    };
    Ok(match s {
        "$remote_addr" | "$binary_remote_addr" => gc::HashBy::Client,
        "$uri" => gc::HashBy::Path,
        "$request_uri" => gc::HashBy::Uri,
        _ => {
            if let Some(name) = of("cookie_") {
                gc::HashBy::Cookie(name)
            } else if let Some(name) = of("arg_") {
                gc::HashBy::Query(name)
            } else if let Some(name) = of("http_") {
                gc::HashBy::Header(name.replace('_', "-"))
            } else {
                return Err(format!(
                    "upstream-hash-by {s:?} is not supported: one of $remote_addr, $uri, $request_uri, $http_<header>, $cookie_<name> and $arg_<name> is"
                ));
            }
        }
    })
}

/// The defaults are those of ingress-nginx. Credentials for every website
/// are nothing browsers take, so they are only sent with named ones.
fn cors(set: &Settings<'_>) -> Result<gc::Cors, String> {
    let list = |name: &str, usual: &str| -> Result<Vec<String>, String> {
        let usual = usual.split(',').filter(|s| !s.is_empty());
        let given = set.list(name)?;
        Ok(given.unwrap_or_else(|| usual.map(str::to_owned).collect()))
    };
    let allow_origins = list("cors-allow-origin", "*")?;
    let any = allow_origins.iter().any(|o| o == "*");
    let policy = gc::Cors {
        allow_methods: list("cors-allow-methods", "GET,PUT,POST,DELETE,PATCH,OPTIONS")?,
        allow_headers: list(
            "cors-allow-headers",
            "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization",
        )?,
        expose_headers: list("cors-expose-headers", "")?,
        allow_credentials: set.on("cors-allow-credentials")?.unwrap_or(true) && !any,
        max_age_seconds: (set.number("cors-max-age")?)
            .unwrap_or(gc::MAX_CORS_AGE_SECONDS)
            .min(gc::MAX_CORS_AGE_SECONDS),
        allow_origins,
    };
    match policy.problems().first() {
        None => Ok(policy),
        Some(e) => Err(format!("CORS: {}", e.message)),
    }
}

/// A size as NGINX writes it: `8m`, `512k`, `1g` or bytes; 0 is no limit.
fn size(s: &str) -> Result<u64, String> {
    let wrong = || format!("proxy-body-size: {s:?} is no size such as 8m");
    let (n, unit) = match s.char_indices().next_back() {
        Some((i, 'k' | 'K')) => (&s[..i], 1 << 10),
        Some((i, 'm' | 'M')) => (&s[..i], 1 << 20),
        Some((i, 'g' | 'G')) => (&s[..i], 1 << 30),
        _ => (s, 1),
    };
    let n: u64 = n.parse().map_err(|_| wrong())?;
    match n.checked_mul(unit).ok_or_else(wrong)? {
        0 => Ok(gc::MAX_BODY_LIMIT),
        n if n > gc::MAX_BODY_LIMIT => Err(format!("proxy-body-size: {s} is over 1024g")),
        n => Ok(n),
    }
}
