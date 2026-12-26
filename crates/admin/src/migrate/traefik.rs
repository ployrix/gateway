//! Traefik: the dynamic configuration as JSON (`http.routers`,
//! `http.services`, `http.middlewares`, as in a file provider's file) or the
//! API's `/api/rawdata` answer. YAML or TOML files are converted to JSON
//! first (for example `yq -o=json`).

use serde_json::{Map, Value};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use super::spelling::{Inside, Spelling, folded};
use super::{Action, ForwardAuth, Group, Import, Location, Mw, Site, prefix_of};

/// Most alternatives one rule may expand to.
const MAX_ALTERNATIVES: usize = 32;
const MAX_RULE: usize = 4096;
const MAX_CHAIN_DEPTH: usize = 8;

/// Traefik's settings in the spelling its documentation has; it takes them
/// in any letter case. Every one that is read below is among them.
const SETTINGS: &[&str] = &[
    // Parts of a configuration.
    "http",
    "tcp",
    "udp",
    "tls",
    "routers",
    "services",
    "middlewares",
    "serversTransports",
    "models",
    "tcpRouters",
    "tcpServices",
    "tcpMiddlewares",
    "udpRouters",
    "udpServices",
    // Routers.
    "entryPoints",
    "service",
    "rule",
    "ruleSyntax",
    "priority",
    "parentRefs",
    "observability",
    "accessLogs",
    "metrics",
    "tracing",
    "traceVerbosity",
    "options",
    "passthrough",
    "certResolver",
    "domains",
    "main",
    "sans",
    // Services.
    "loadBalancer",
    "weighted",
    "mirroring",
    "failover",
    "highestRandomWeight",
    "servers",
    "url",
    "address",
    "weight",
    "preservePath",
    "passHostHeader",
    "responseForwarding",
    "flushInterval",
    "serversTransport",
    "strategy",
    "proxyProtocol",
    "version",
    "terminationDelay",
    "sticky",
    "cookie",
    "name",
    "secure",
    "httpOnly",
    "sameSite",
    "maxAge",
    "path",
    "domain",
    "healthCheck",
    "passiveHealthCheck",
    "failureWindow",
    "maxFailedAttempts",
    "scheme",
    "mode",
    "method",
    "status",
    "port",
    "interval",
    "unhealthyInterval",
    "timeout",
    "hostname",
    "followRedirects",
    "mirrorBody",
    "maxBodySize",
    "mirrors",
    "percent",
    "fallback",
    // Transports.
    "serverName",
    "insecureSkipVerify",
    "rootCAs",
    "certificates",
    "certFile",
    "keyFile",
    "maxIdleConnsPerHost",
    "forwardingTimeouts",
    "dialTimeout",
    "responseHeaderTimeout",
    "idleConnTimeout",
    "readIdleTimeout",
    "pingTimeout",
    "disableHTTP2",
    "peerCertURI",
    "spiffe",
    // TLS options.
    "minVersion",
    "maxVersion",
    "cipherSuites",
    "curvePreferences",
    "clientAuth",
    "caFiles",
    "clientAuthType",
    "sniStrict",
    "alpnProtocols",
    "preferServerCipherSuites",
    "disableSessionTickets",
    "stores",
    "defaultCertificate",
    "defaultGeneratedCert",
    // Middlewares.
    "addPrefix",
    "prefix",
    "prefixes",
    "forceSlash",
    "stripPrefix",
    "stripPrefixRegex",
    "replacePath",
    "replacePathRegex",
    "regex",
    "replacement",
    "chain",
    "ipWhiteList",
    "ipAllowList",
    "sourceRange",
    "ipStrategy",
    "depth",
    "excludedIPs",
    "ipv6Subnet",
    "rejectStatusCode",
    "errors",
    "query",
    "statusRewrites",
    "rateLimit",
    "average",
    "period",
    "burst",
    "sourceCriterion",
    "requestHeaderName",
    "requestHost",
    "redis",
    "redirectRegex",
    "redirectScheme",
    "permanent",
    "basicAuth",
    "digestAuth",
    "users",
    "usersFile",
    "realm",
    "removeHeader",
    "headerField",
    "forwardAuth",
    "trustForwardHeader",
    "authResponseHeaders",
    "authResponseHeadersRegex",
    "authRequestHeaders",
    "addAuthCookiesToResponse",
    "forwardBody",
    "maxResponseBodySize",
    "preserveLocationHeader",
    "preserveRequestMethod",
    "ca",
    "caOptional",
    "cert",
    "key",
    "inFlightReq",
    "inFlightConn",
    "amount",
    "buffering",
    "maxRequestBodyBytes",
    "memRequestBodyBytes",
    "maxResponseBodyBytes",
    "memResponseBodyBytes",
    "retryExpression",
    "circuitBreaker",
    "expression",
    "checkPeriod",
    "fallbackDuration",
    "recoveryDuration",
    "responseCode",
    "compress",
    "excludedContentTypes",
    "includedContentTypes",
    "minResponseBodyBytes",
    "encodings",
    "defaultEncoding",
    "passTLSClientCert",
    "pem",
    "info",
    "retry",
    "attempts",
    "initialInterval",
    "contentType",
    "autoDetect",
    "grpcWeb",
    "allowOrigins",
    "plugin",
    // The headers middleware.
    "headers",
    "customRequestHeaders",
    "customResponseHeaders",
    "accessControlAllowCredentials",
    "accessControlAllowHeaders",
    "accessControlAllowMethods",
    "accessControlAllowOriginList",
    "accessControlAllowOriginListRegex",
    "accessControlExposeHeaders",
    "accessControlMaxAge",
    "addVaryHeader",
    "allowedHosts",
    "hostsProxyHeaders",
    "sslRedirect",
    "sslTemporaryRedirect",
    "sslHost",
    "sslForceHost",
    "sslProxyHeaders",
    "stsSeconds",
    "stsIncludeSubdomains",
    "stsPreload",
    "forceSTSHeader",
    "frameDeny",
    "customFrameOptionsValue",
    "contentTypeNosniff",
    "browserXssFilter",
    "customBrowserXSSValue",
    "contentSecurityPolicy",
    "contentSecurityPolicyReportOnly",
    "publicKey",
    "referrerPolicy",
    "permissionsPolicy",
    "featurePolicy",
    "isDevelopment",
];

pub(super) const SPELLING: Spelling = Spelling {
    known: |_, key| {
        static KNOWN: LazyLock<HashMap<String, &str>> =
            LazyLock::new(|| SETTINGS.iter().map(|k| (folded(k), *k)).collect());
        KNOWN.get(&folded(key)).map(|k| (*k).to_owned())
    },
    inside: |of, _, key| match key {
        "routers"
        | "services"
        | "middlewares"
        | "serversTransports"
        | "models"
        | "options"
        | "stores"
        | "tcpRouters"
        | "tcpServices"
        | "tcpMiddlewares"
        | "udpRouters"
        | "udpServices"
        | "customRequestHeaders"
        | "customResponseHeaders"
        | "sslProxyHeaders"
        | "statusRewrites" => Inside::Names,
        // Those it asks with; as a middleware, `headers` has settings.
        "headers" if of == Some("healthCheck") => Inside::Names,
        "plugin" => Inside::Unread,
        _ => Inside::Settings,
    },
};

pub fn read(text: &str) -> Result<Import, String> {
    let mut v: Value = serde_json::from_str(text).map_err(|e| {
        format!(
            "Traefik's configuration is read as JSON ({e}): convert a YAML or TOML file first \
             (for example yq -o=json), or paste the answer of /api/rawdata"
        )
    })?;
    SPELLING.respell(&mut v)?;
    let (http, raw) = match v.get("http") {
        Some(h) => (h.clone(), false),
        None if v.get("routers").is_some() => (v.clone(), true),
        None if v.get("tcp").is_some() || v.get("udp").is_some() => (Value::Null, false),
        None if v.get("tcpRouters").is_some() || v.get("udpRouters").is_some() => (v.clone(), true),
        None => return Err("no http.routers found (nor /api/rawdata's routers)".into()),
    };
    let empty = Map::new();
    let obj = |k: &str| {
        http.get(k)
            .and_then(Value::as_object)
            .unwrap_or(&empty)
            .clone()
    };
    let (mut routers, services) = (obj("routers"), obj("services"));
    let mut middlewares = obj("middlewares");
    routers.values_mut().for_each(names_as_lists);
    for chain in middlewares.values_mut().filter_map(|m| m.get_mut("chain")) {
        names_as_lists(chain);
    }
    let transports = obj("serversTransports");
    let mut imp = Import::default();
    // Certificates and TLS options of the file provider: the gateway's own
    // TLS settings and ACME (or an imported certificate) take their place.
    if v.get("tls").is_some_and(|t| !t.is_null()) {
        imp.skip(
            "tls",
            "tls (certificates, options, stores)",
            "certificate files and TLS options are not read: HTTPS uses ACME (or import the certificate in Certificates)",
        );
    }
    if raw {
        super::streams::traefik(
            &v["tcpRouters"],
            &v["tcpServices"],
            &v["udpRouters"],
            &v["udpServices"],
            &Value::Null,
            &mut imp,
        );
    } else {
        let (tcp, udp) = (&v["tcp"], &v["udp"]);
        super::streams::traefik(
            &tcp["routers"],
            &tcp["services"],
            &udp["routers"],
            &udp["services"],
            &v["tls"]["options"],
            &mut imp,
        );
    }
    let r = Refs {
        services: &services,
        middlewares: &middlewares,
        transports: &transports,
        tls_options: &v["tls"]["options"],
    };
    if !raw {
        imp.skip(
            "static configuration",
            "middlewares of an entry point",
            "a dynamic configuration does not show them: if an entry point has some (http.middlewares), such as a forwardAuth, add them to its routes by hand, or paste /api/rawdata instead",
        );
    }
    let mut seen = Seen {
        any_tls: routers.values().any(is_tls),
        ..Seen::default()
    };
    // Traefik asks the router with the highest priority first; without one
    // of its own, a router's is the length of its rule.
    // Which of two equal ones wins is not defined there: the protected one
    // comes first here.
    let mut order = Vec::with_capacity(routers.len());
    for (name, v) in &routers {
        let open = !protected(v, name, &r, &mut imp);
        let names = v["rule"].as_str().and_then(hosts_of).unwrap_or_default();
        let mut plain = Vec::new();
        let moves = sends_to_https(v, name, &r, &mut imp).is_some();
        for tls in schemes(v, !open, moves, seen.any_tls) {
            if *tls {
                seen.https.extend(names.iter().cloned());
            } else {
                plain.clone_from(&names);
            }
        }
        for name in &plain {
            *seen.later.entry(name.clone()).or_default() += 1;
        }
        order.push((std::cmp::Reverse(priority(v)), open, name, v, plain));
    }
    order.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    // Counts on hosts that have a path expression only (`in_source_order`).
    let mut place = i32::try_from(order.len()).unwrap_or(i32::MAX);
    for (.., name, router, plain) in order {
        for name in &plain {
            let left = seen.later.get_mut(name).map(|n| {
                *n -= 1;
                *n
            });
            if left == Some(0) {
                seen.later.remove(name);
            }
        }
        let from = imp.sites.len();
        router_of(name, router, &r, &mut imp, &mut seen);
        for s in &mut imp.sites[from..] {
            s.locations.iter_mut().for_each(|l| l.priority = place);
        }
        place -= 1;
    }
    if seen.any_tls && refs_default_unseen(&r) {
        imp.skip(
            "tls.options",
            "the default TLS options",
            "they are not in this configuration (/api/rawdata never shows them): if they ask for client certificates (clientAuth), the imported HTTPS routes are open until you add client_certificate to them. Check before you apply",
        );
    }
    if refs_default_unseen(&r) && imp.streams.iter().any(|s| s.tls) {
        imp.skip(
            "tls.options",
            "the default TLS options of TCP routers",
            "they are not in this configuration (/api/rawdata never shows them): if they ask for client certificates (clientAuth), remove the imported TCP routes that end TLS, which cannot ask for one. Check before you apply",
        );
    }
    close(&mut imp, &seen);
    Ok(imp)
}

#[derive(Clone, Copy)]
pub(super) struct Refs<'a> {
    pub(super) services: &'a Map<String, Value>,
    pub(super) middlewares: &'a Map<String, Value>,
    /// The file provider's `serversTransports`.
    pub(super) transports: &'a Map<String, Value>,
    /// The file provider's `tls.options`.
    pub(super) tls_options: &'a Value,
}

fn refs_default_unseen(r: &Refs<'_>) -> bool {
    r.tls_options.get("default").is_none()
}

/// Why a router's TLS options may turn visitors away: they ask for client
/// certificates, or cannot be seen.
pub(super) fn client_certificates(r: &Value, tls: bool, refs: &Refs<'_>) -> Option<&'static str> {
    if !tls {
        return None;
    }
    let name = r["tls"]["options"].as_str().unwrap_or("default");
    let name = name.split_once('@').map_or(name, |(n, _)| n);
    match refs.tls_options.get(name) {
        // Every HTTPS router has these: reported once, for all of them.
        None if name == "default" => None,
        None => Some(
            "these TLS options are not in the configuration and may ask for client certificates: the router answers 403 until you check them (client_certificate)",
        ),
        Some(o) => {
            let c = &o["clientAuth"];
            let none = c.is_null()
                || c["clientAuthType"] == "NoClientCert"
                || c.as_object().is_some_and(Map::is_empty);
            (!none).then_some(
                "client certificates are not converted: the router answers 403 until you add client_certificate to it",
            )
        }
    }
}

/// A setting of a router that is not known here. It may turn visitors away,
/// as `parentRefs` does: the middlewares of the parents are for it too.
pub(super) fn unknown_setting(r: &Value) -> Option<String> {
    let known = |k: &str| {
        matches!(
            k,
            "entryPoints" | "middlewares" | "service" | "rule" | "ruleSyntax" | "priority"
                | "tls" | "observability"
                // Of /api/rawdata.
                | "status" | "using" | "error" | "name" | "provider"
        )
    };
    let of_tls = |k: &str| matches!(k, "passthrough" | "options" | "certResolver" | "domains");
    let unknown = |of: &'_ Value, known: &dyn Fn(&str) -> bool| {
        let mut all = of.as_object()?.iter();
        all.find(|(k, v)| !known(k) && !v.is_null())
            .map(|(k, _)| k.clone())
    };
    unknown(r, &known).or_else(|| unknown(&r["tls"], &of_tls).map(|k| format!("tls.{k}")))
}

/// What `by` (a router, a service, a chain) means with `name`: that very
/// name, or the one of its own provider. Another provider's is never meant:
/// Traefik would not find it either, and it may be a different thing.
pub(super) fn lookup<'a>(
    m: &'a Map<String, Value>,
    name: &str,
    by: &str,
) -> Option<(&'a String, &'a Value)> {
    if let Some(kv) = m.get_key_value(name) {
        return Some(kv);
    }
    if !name.contains('@') {
        if let Some((_, provider)) = by.split_once('@') {
            return m.get_key_value(&format!("{name}@{provider}"));
        }
        return m
            .iter()
            .find(|(k, _)| k.split_once('@').is_some_and(|(n, _)| n == name));
    }
    None
}

/// Writes the names a router or a chain has as lists. Traefik also takes
/// one text with commas in it. Anything else becomes the name of something
/// that does not exist, which leaves the router closed.
pub(super) fn names_as_lists(of: &mut Value) {
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    for key in ["middlewares", "entryPoints"] {
        let Some(v) = of.get_mut(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let names: Vec<String> = match &*v {
            Value::String(s) => (s.split(',').map(str::trim))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            Value::Array(all) => all.iter().map(text).collect(),
            other => vec![text(other)],
        };
        *v = names.into();
    }
}

pub(super) fn entry_points(router: &Value) -> impl Iterator<Item = &str> {
    router["entryPoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn is_tls_entry(e: &str) -> bool {
    matches!(e, "websecure" | "https")
}

fn priority(router: &Value) -> i128 {
    match router["priority"].as_i64() {
        Some(p) if p != 0 => p.into(),
        _ => router["rule"].as_str().map_or(0, |r| r.len() as i128),
    }
}

/// What the routers read so far answer.
#[derive(Default)]
struct Seen {
    claims: Vec<Claim>,
    /// Hosts of protected routers that were not converted: another router
    /// would serve their paths without the protection.
    closed: Vec<String>,
    /// The same for a router whose hosts cannot be read.
    all_closed: bool,
    /// Some router serves HTTPS.
    any_tls: bool,
    /// The names that some router serves by HTTPS.
    https: HashSet<String>,
    /// How many routers still to come serve a name by plain HTTP.
    later: BTreeMap<String, usize>,
}

impl Seen {
    /// The names that a router still to come serves by plain HTTP, of those
    /// in `rule` if it has any, where none before takes what `alt` is for.
    fn open_later(&self, alt: &Alt, rule: Option<Vec<String>>, imp: &mut Import) -> Vec<String> {
        let mut names = match rule {
            Some(names) => names,
            None => self.later.keys().cloned().collect(),
        };
        names.sort_unstable();
        names.dedup();
        names.retain(|h| self.later.contains_key(h));
        if !imp.charge(names.len() * (self.claims.len() + 16) / 1024) {
            return Vec::new();
        }
        let taken = |c: &Claim, h: &str| c.covers(false, h, alt) == Some(true);
        names.retain(|h| !self.claims.iter().any(|c| taken(c, h)));
        names
    }
}

/// Requests a router with a higher priority answers.
struct Claim {
    tls: bool,
    /// `None` for every host.
    host: Option<String>,
    prefix: String,
    exact: bool,
    regex: Option<String>,
    methods: Vec<String>,
    protected: bool,
    /// The router's middlewares, as written.
    middlewares: Value,
    /// Traefik gives it only some of these requests, not known which.
    some: bool,
}

impl Claim {
    /// All that `alt` is for by plain HTTP, which goes to HTTPS.
    fn of(alt: &Alt, host: Option<String>, some: bool) -> Self {
        Self {
            tls: false,
            host,
            some,
            prefix: alt.prefix.clone(),
            exact: alt.exact,
            regex: alt.regex.clone(),
            methods: alt.methods.clone(),
            protected: false,
            middlewares: Value::Null,
        }
    }

    /// Whether this router answers everything (`Some(true)`) or a part
    /// (`Some(false)`) of what a route for `alt` is for.
    fn covers(&self, tls: bool, host: &str, alt: &Alt) -> Option<bool> {
        let (prefix, exact, methods) = (alt.prefix.as_str(), alt.exact, &alt.methods);
        if self.regex.is_some() && self.regex != alt.regex {
            return None;
        }
        let path = if self.exact {
            exact && self.prefix == prefix
        } else {
            self.prefix == "/"
                || prefix
                    .strip_prefix(self.prefix.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let other = self.host.as_deref().is_some_and(|h| h != host);
        if self.tls != tls || other || !path {
            return None;
        }
        let has = |m: &String| self.methods.contains(m);
        if self.methods.is_empty() || (!methods.is_empty() && methods.iter().all(has)) {
            return Some(true);
        }
        (methods.is_empty() || methods.iter().any(has)).then_some(false)
    }
}

/// Whether one of the router's middlewares may refuse a visitor. One that
/// cannot be found counts.
fn protected(r: &Value, router: &str, refs: &Refs<'_>, imp: &mut Import) -> bool {
    if client_certificates(r, is_tls(r), refs).is_some() || unknown_setting(r).is_some() {
        return true;
    }
    // Each with what names it: a chain's own names are of its provider.
    let mut names: Vec<(String, usize, String)> = r["middlewares"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| (s.to_owned(), 0, router.to_owned()))
        .collect();
    while let Some((m, depth, by)) = names.pop() {
        if !imp.spend() {
            return true;
        }
        let Some((key, def)) = lookup(refs.middlewares, &m, &by) else {
            return true;
        };
        for (kind, cfg) in def.as_object().into_iter().flatten() {
            match kind.as_str() {
                "status" | "usedBy" | "name" | "provider" | "type" | "error" => {}
                "addPrefix" | "buffering" | "circuitBreaker" | "compress" | "contentType"
                | "errors" | "grpcWeb" | "headers" | "redirectRegex" | "redirectScheme"
                | "replacePath" | "replacePathRegex" | "retry" | "stripPrefix"
                | "stripPrefixRegex" => {}
                "chain" if depth < MAX_CHAIN_DEPTH => names.extend(
                    cfg["middlewares"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(|c| (c.to_owned(), depth + 1, key.clone())),
                ),
                _ => return true,
            }
        }
    }
    false
}

/// The status with which a middleware sends whoever comes by plain HTTP to
/// the same address by HTTPS. It does nothing for the others.
fn to_https(kind: &str, cfg: &Value) -> Option<u16> {
    let text = |key: &str| cfg[key].as_str().unwrap_or_default();
    let leads_there = match kind {
        "redirectScheme" => text("scheme") == "https",
        "redirectRegex" => {
            let regex = text("regex").replace(r"\/", "/");
            let regex = regex.trim_start_matches('^').trim_end_matches('$');
            matches!(regex, "http://(.*)" | "http://(.+)")
                && matches!(text("replacement"), "https://${1}" | "https://$1")
        }
        _ => false,
    };
    let permanent = cfg["permanent"].as_bool().unwrap_or(false);
    leads_there.then_some(if permanent { 301 } else { 302 })
}

/// The status with which a router sends all that come to it by plain HTTP to
/// HTTPS, when it does.
fn sends_to_https(r: &Value, router: &str, refs: &Refs<'_>, imp: &mut Import) -> Option<u16> {
    let web = |e: &str| matches!(e, "web" | "http");
    let anywhere = entry_points(r).next().is_none();
    if has_tls(r) || !(anywhere || entry_points(r).any(web)) {
        return None;
    }
    let texts = |list: &Value, depth: usize, by: &str| -> Vec<(String, usize, String)> {
        let all = list.as_array().into_iter().flatten().rev();
        all.filter_map(Value::as_str)
            .map(|m| (m.to_owned(), depth, by.to_owned()))
            .collect()
    };
    let mut names = texts(&r["middlewares"], 0, router);
    while let Some((m, depth, by)) = names.pop() {
        if !imp.spend() {
            return None;
        }
        let (key, def) = lookup(refs.middlewares, &m, &by)?;
        for (kind, cfg) in def.as_object().into_iter().flatten() {
            match kind.as_str() {
                "chain" if depth < MAX_CHAIN_DEPTH => {
                    names.extend(texts(&cfg["middlewares"], depth + 1, key));
                }
                _ => {
                    if let Some(code) = to_https(kind, cfg) {
                        return Some(code);
                    }
                }
            }
        }
    }
    None
}

/// Sends the plain requests that `alt` is for to HTTPS, on its hosts.
fn send_to_https(at: &str, code: u16, alt: Alt, imp: &mut Import, seen: &mut Seen) {
    if alt.hosts.is_empty() {
        return;
    }
    let whole = alt.prefix == "/" && !alt.exact && alt.regex.is_none() && alt.methods.is_empty();
    if whole {
        // Nothing of what is still to come is open there.
        seen.later
            .retain(|h, _| alt.hosts.binary_search(h).is_err());
    }
    let taken = alt.taken();
    imp.add_site(Site {
        at: at.to_owned(),
        hosts: alt.hosts,
        tls: false,
        forwarded: None,
        locations: vec![Location {
            prefix: alt.prefix,
            exact: alt.exact,
            regex: alt.regex,
            taken,
            methods: alt.methods,
            ..Location::whole(at.to_owned(), Action::RedirectHttps(code))
        }],
    });
}

/// A router that leads to HTTPS, and it is not known whom. It comes before
/// those that would serve its names by plain HTTP.
fn some_to_https(at: &str, rule: &str, code: u16, imp: &mut Import, seen: &mut Seen) {
    let mut all = Alt {
        prefix: "/".into(),
        ..Alt::default()
    };
    let names = seen.open_later(&all, hosts_of(rule), imp);
    let (there, here): (Vec<_>, Vec<_>) = names.into_iter().partition(|h| seen.https.contains(h));
    if !there.is_empty() {
        imp.skip(
            at.to_owned(),
            there.join(", "),
            "it sends visitors of plain HTTP to HTTPS, and which of them is not known here: all of them are sent there",
        );
        let claims = there.iter().map(|h| Claim::of(&all, Some(h.clone()), true));
        seen.claims.extend(claims);
        all.hosts = there;
        send_to_https(at, code, all, imp, seen);
    }
    // A proxy in front may serve their HTTPS: it would get those it sends
    // here back without end.
    if !here.is_empty() {
        imp.skip(
            at.to_owned(),
            here.join(", "),
            "it sends visitors of plain HTTP to HTTPS, but no router has these names for HTTPS: they are served by plain HTTP. If a proxy in front ends HTTPS, let it send them there",
        );
    }
}

/// The hosts a rule is limited to, if it can be read.
fn hosts_of(rule: &str) -> Option<Vec<String>> {
    parse_rule(rule).ok().and_then(|e| rule_hosts(&e))
}

/// A protected router that is left out: its hosts are closed.
fn left_out(rule: &str, seen: &mut Seen) {
    match hosts_of(rule) {
        Some(hosts) => seen.closed.extend(hosts),
        None => seen.all_closed = true,
    }
}

/// The hosts a rule is limited to; `None` when it may match others.
fn rule_hosts(e: &Expr) -> Option<Vec<String>> {
    match e {
        Expr::Call(n, args) if n == "Host" => {
            Some(args.iter().map(|h| h.to_ascii_lowercase()).collect())
        }
        Expr::And(a, b) => rule_hosts(a).or_else(|| rule_hosts(b)),
        Expr::Or(a, b) => {
            let mut hosts = rule_hosts(a)?;
            hosts.extend(rule_hosts(b)?);
            Some(hosts)
        }
        Expr::Call(..) | Expr::Not(_) => None,
    }
}

/// Answers 403 on the hosts of protected routers that were left out.
fn close(imp: &mut Import, seen: &Seen) {
    if !seen.all_closed && seen.closed.is_empty() {
        return;
    }
    let closed: HashSet<&String> = seen.closed.iter().collect();
    let (mut reported, mut said) = (Vec::new(), HashSet::new());
    for mut site in std::mem::take(&mut imp.sites) {
        let (shut, open): (Vec<String>, Vec<String>) = std::mem::take(&mut site.hosts)
            .into_iter()
            .partition(|h| seen.all_closed || closed.contains(h));
        if !shut.is_empty() {
            let mut s = Site {
                hosts: shut,
                ..site.clone()
            };
            for l in &mut s.locations {
                if !matches!(l.action, Action::RedirectHttps(_)) {
                    l.action = Action::Respond(403);
                    l.mw = Mw::default();
                }
            }
            for h in &s.hosts {
                if said.insert(h.clone()) {
                    reported.push(h.clone());
                }
            }
            imp.sites.push(s);
        }
        if !open.is_empty() {
            site.hosts = open;
            imp.sites.push(site);
        }
    }
    for h in reported {
        imp.skip(
            format!("host {h}"),
            "a protected router was not converted",
            "its paths would be served by another router without that protection: the whole host answers 403 until you add the protected route by hand",
        );
    }
}

fn has_tls(r: &Value) -> bool {
    r.get("tls").is_some_and(|t| !t.is_null())
}

/// Whether a router answers HTTPS, by its own word or by its entry points.
fn is_tls(r: &Value) -> bool {
    has_tls(r) || entry_points(r).any(is_tls_entry)
}

/// The listeners a router gets its routes on: the one for HTTPS (`true`), the
/// one for plain HTTP, or both. `moves`: it sends plain HTTP to HTTPS.
fn schemes(r: &Value, guarded: bool, moves: bool, any_tls: bool) -> &'static [bool] {
    let tls = is_tls(r);
    // Without `tls` of its own, a router also answers plain HTTP on `web`,
    // and one without entry points answers on all of them. A protected one
    // is kept on both, or an open router would serve its paths on the other.
    // So is one that sends there, for plain HTTP.
    let both = !has_tls(r)
        && if tls {
            moves || guarded && entry_points(r).any(|e| !is_tls_entry(e))
        } else {
            guarded && entry_points(r).next().is_none() && any_tls
        };
    match (both, tls) {
        (true, _) => &[true, false],
        (false, true) => &[true],
        (false, false) => &[false],
    }
}

fn router_of(name: &str, r: &Value, refs: &Refs<'_>, imp: &mut Import, seen: &mut Seen) {
    let at = format!("router {name}");
    let Some(rule) = r["rule"].as_str() else {
        imp.skip(at, "rule", "has no rule");
        return;
    };
    let alts = match parse_rule(rule).and_then(|e| alternatives(&e, imp)) {
        Ok(a) => a,
        Err(e) => {
            imp.skip(at.clone(), told(rule), &format!("rule not converted: {e}"));
            if protected(r, name, refs, imp) {
                left_out(rule, seen);
            } else if let Some(code) = sends_to_https(r, name, refs, imp) {
                some_to_https(&at, rule, code, imp, seen);
            }
            return;
        }
    };
    if r.get("priority").is_some() {
        imp.skip(
            at.clone(),
            "priority",
            "the gateway orders routes itself (exact paths, then longest prefixes; hosts with a path expression keep this order); a router another one with a higher priority hides is left out",
        );
    }
    let entry: Vec<&str> = entry_points(r).collect();
    let guarded = protected(r, name, refs, imp);
    let moves = sends_to_https(r, name, refs, imp);
    let schemes = schemes(r, guarded, moves.is_some(), seen.any_tls);
    // Other entry points may listen on a private address or port; the
    // gateway serves every address, so the router fails closed.
    let mut ok = true;
    if let Some(why) = client_certificates(r, is_tls(r), refs) {
        imp.skip(at.clone(), "tls.options", why);
        ok = false;
    }
    if let Some(key) = unknown_setting(r) {
        imp.skip(
            at.clone(),
            key,
            "this setting of the router is not converted and may decide who is let in: the router answers 403 until you check it",
        );
        ok = false;
    }
    let private: Vec<&str> = entry
        .iter()
        .copied()
        .filter(|e| !matches!(*e, "web" | "websecure" | "http" | "https"))
        .collect();
    if !private.is_empty() {
        imp.skip(
            at.clone(),
            format!("entryPoints {}", private.join(", ")),
            "entry points other than web and websecure may listen on a private address or port; the gateway serves every address",
        );
        ok = false;
    }

    // The backend.
    let Some(svc_name) = r["service"].as_str() else {
        imp.skip(at, "service", "has no service");
        if guarded {
            left_out(rule, seen);
        }
        return;
    };
    let group = service(svc_name, name, refs, imp);

    // Middlewares, in order; chains are expanded.
    let mut mw = Mw::default();
    let mut change: Option<PathChange> = None;
    let mut redirect_https = None;
    let mut redirect_www: Option<(WwwRedirect, u16)> = None;
    let mut names: Vec<(String, usize, String)> = r["middlewares"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| (s.to_owned(), 0, name.to_owned()))
        .rev()
        .collect();
    while let Some((m, depth, by)) = names.pop() {
        if !imp.spend() {
            return;
        }
        let Some((key, def)) = lookup(refs.middlewares, &m, &by) else {
            imp.skip(
                at.clone(),
                format!("middleware {m}"),
                "not found in the configuration",
            );
            ok = false;
            continue;
        };
        let mat = format!("middleware {key}");
        let Some((kind, cfg)) = def.as_object().and_then(|o| {
            o.iter().find(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "status" | "usedBy" | "name" | "provider" | "type" | "error"
                )
            })
        }) else {
            continue;
        };
        match kind.as_str() {
            "chain" if depth < MAX_CHAIN_DEPTH => {
                for c in cfg["middlewares"].as_array().into_iter().flatten().rev() {
                    if let Some(c) = c.as_str() {
                        names.push((c.to_owned(), depth + 1, key.clone()));
                    }
                }
            }
            "redirectScheme" | "redirectRegex" if to_https(kind, cfg).is_some() => {
                redirect_https = to_https(kind, cfg);
            }
            "redirectRegex" => match www_redirect(cfg) {
                Some(w) if redirect_www.is_none() && redirect_https.is_none() => {
                    let code = if cfg["permanent"].as_bool().unwrap_or(false) {
                        301
                    } else {
                        302
                    };
                    redirect_www = Some((w, code));
                }
                Some(_) => {
                    imp.skip(
                        at.clone(),
                        mat,
                        "several redirects on one router are not converted",
                    );
                    ok = false;
                }
                None => {
                    imp.skip(
                        at.clone(),
                        format!("{mat} (redirectRegex)"),
                        "only www to apex redirects that keep the path (^https?://www\\.<host>/(.*) to https://<host>/${1}, or ^https?://www\\.(.*) to https://${1}) are converted",
                    );
                    ok = false;
                }
            },
            "stripPrefix" | "stripPrefixRegex" | "addPrefix" | "replacePath"
            | "replacePathRegex" => match path_change(kind, cfg, imp) {
                Ok(_) if change.is_some() => {
                    imp.skip(
                        at.clone(),
                        format!("{mat} ({kind})"),
                        "a route changes the path once: several middlewares that do are not combined",
                    );
                    ok = false;
                }
                Ok(c) => change = Some(c),
                Err(why) => {
                    imp.skip(at.clone(), format!("{mat} ({kind})"), &why);
                    ok = false;
                }
            },
            "headers" => {
                for (field, list) in [
                    ("customRequestHeaders", &mut mw.request_headers),
                    ("customResponseHeaders", &mut mw.response_headers),
                ] {
                    let of_request = field == "customRequestHeaders";
                    for (k, v) in cfg[field].as_object().into_iter().flatten() {
                        // An empty value removes the header there too.
                        let v = v.as_str().unwrap_or_default();
                        if let Err(why) = super::put_header(list, k, v, of_request) {
                            imp.skip(at.clone(), format!("{mat}: {field} {k}"), why);
                        }
                    }
                }
                match cors(cfg) {
                    None => {}
                    Some(Ok(c)) if mw.cors.as_ref().is_none_or(|was| *was == c) => {
                        mw.cors = Some(c);
                    }
                    Some(Ok(_)) => imp.skip(
                        at.clone(),
                        format!("{mat}: a second CORS policy"),
                        "a route has one CORS policy: the first is converted",
                    ),
                    Some(Err(why)) => imp.skip(at.clone(), format!("{mat}: CORS"), &why),
                }
                let other: Vec<&String> = cfg
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k)
                    .filter(|k| {
                        !matches!(
                            k.as_str(),
                            "customRequestHeaders" | "customResponseHeaders" | "addVaryHeader"
                        ) && !k.starts_with("accessControl")
                    })
                    .collect();
                if !other.is_empty() {
                    imp.skip(
                        at.clone(),
                        format!(
                            "{mat}: {}",
                            other
                                .iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        "use the security-headers preset or set these by hand",
                    );
                }
            }
            "ipAllowList" | "ipWhiteList" => {
                let range: Vec<String> = cfg["sourceRange"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if range.is_empty() {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: sourceRange"),
                        "an empty or unreadable allow list is not converted (an empty list here would allow everyone)",
                    );
                    ok = false;
                } else if !mw.allow.is_empty() && mw.allow != range {
                    // A client must pass every list; their intersection is
                    // not computed, and a union would widen access.
                    imp.skip(
                        at.clone(),
                        format!("{mat}: a second allow list"),
                        "several different allow lists on one router are not converted: write the single list of addresses they all allow",
                    );
                    ok = false;
                } else {
                    mw.allow = range;
                }
                // The list was about an address in a header; compared with
                // the proxy's own it may let everybody in.
                let own = |s: &Value| {
                    s.as_object().is_some_and(|o| {
                        o.iter()
                            .all(|(k, v)| k == "depth" && (*v == 0 || *v == "0"))
                    })
                };
                if cfg.get("ipStrategy").is_some_and(|s| !own(s)) {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: ipStrategy"),
                        "the address comes from a header there: the router answers 403 until you set the listener's trusted_proxies and the route's ip_allowlist by hand",
                    );
                    ok = false;
                }
            }
            "compress" => mw.compress = true,
            "buffering" => {
                let number = |v: &Value| v.as_u64().or_else(|| v.as_str()?.parse().ok());
                match cfg.get("maxRequestBodyBytes").map(number) {
                    None | Some(Some(0)) => {}
                    Some(Some(n)) => mw.limit_body(n),
                    Some(None) => {
                        imp.skip(
                            at.clone(),
                            format!("{mat}: maxRequestBodyBytes"),
                            "this is no size: the router answers 403 until you set the route's limit by hand",
                        );
                        ok = false;
                    }
                }
                for k in ["maxResponseBodyBytes", "retryExpression"] {
                    if cfg.get(k).is_some_and(|v| *v != 0 && *v != "0" && *v != "") {
                        imp.skip(
                            at.clone(),
                            format!("{mat}: {k}"),
                            "bodies are passed on as they come, not collected: there is no such setting",
                        );
                    }
                }
            }
            "grpcWeb" => imp.skip(
                at.clone(),
                format!("{mat} (grpcWeb)"),
                "gRPC-Web needs no setting here; for scripts of other websites add their origins and the call's headers to the route's cors by hand",
            ),
            "rateLimit" => match rate_limit(cfg, name) {
                Ok(None) => {}
                Ok(Some(_)) if mw.rate_limit.is_some() => {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: a second rate limit"),
                        "several rate limits on one router are not combined",
                    );
                    ok = false;
                }
                Ok(Some(rl)) => mw.rate_limit = Some(rl),
                Err(why) => {
                    imp.skip(at.clone(), mat, &why);
                    ok = false;
                }
            },
            "forwardAuth" if change.is_some() => {
                imp.skip(
                    at.clone(),
                    format!("{mat} (forwardAuth)"),
                    "the path is changed before it, so Traefik asks about the new path; the gateway asks about the visitor's: adapt the service's rules and add it by hand",
                );
                ok = false;
            }
            "forwardAuth" => match forward_auth(cfg, key, imp) {
                Ok(_) if mw.forward_auth.is_some() => {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: a second forwardAuth"),
                        "a route asks one sign-in service",
                    );
                    ok = false;
                }
                Ok(f) => {
                    // It writes these headers after what came before it (and
                    // never sees a visitor's).
                    mw.request_headers.retain(|k, _| {
                        let k = super::ruled_header(k);
                        !f.response_headers.iter().any(|h| h.eq_ignore_ascii_case(k))
                    });
                    // The service is asked with what the visitor sent, and
                    // may trust it.
                    if !mw.request_headers.is_empty() {
                        let why = "header rules come before it: Traefik's sign-in service sees what they write, here it would see what the visitor sent in those headers: the router answers 403 until you check that and add the sign-in by hand";
                        imp.skip(at.clone(), format!("{mat} (forwardAuth)"), why);
                        ok = false;
                    }
                    mw.forward_auth = Some(f);
                }
                Err(why) => {
                    imp.skip(at.clone(), mat, &why);
                    ok = false;
                }
            },
            "basicAuth" => {
                let users: Vec<&str> = cfg["users"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if users.is_empty() && cfg.get("usersFile").is_none() {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: users"),
                        "no user was readable: the protection is not converted",
                    );
                    ok = false;
                }
                let before = std::mem::take(&mut mw.basic_auth);
                for u in &users {
                    match u.split_once(':') {
                        Some((name, hash))
                            if ["$2a$", "$2b$", "$2y$"].iter().any(|p| hash.starts_with(p)) =>
                        {
                            mw.basic_auth.push((name.to_owned(), hash.to_owned()));
                        }
                        Some((name, _)) => {
                            imp.skip(
                                at.clone(),
                                format!("{mat}: user {name}"),
                                "only bcrypt hashes are converted; set a new password",
                            );
                            ok = false;
                        }
                        None => {
                            imp.skip(
                                at.clone(),
                                format!("{mat}: a user entry"),
                                "not in name:hash form",
                            );
                            ok = false;
                        }
                    }
                }
                if !before.is_empty() && before != mw.basic_auth {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: a second basicAuth"),
                        "Traefik asks for both, and a client sends one password: the router answers 403 until you choose one",
                    );
                    ok = false;
                }
                if cfg.get("usersFile").is_some() {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: usersFile"),
                        "password files are not read: add users by hand",
                    );
                    ok = false;
                }
            }
            other => {
                imp.skip(
                    at.clone(),
                    format!("{mat} ({other})"),
                    "this middleware is not converted",
                );
                ok = false;
            }
        }
    }
    // Last: it wins over a `Host` of the middlewares.
    if let Some((key, def)) = lookup(refs.services, svc_name, name)
        && let Some(host) = own_host(&def["loadBalancer"])
    {
        let put = host.and_then(|h| super::put_header(&mut mw.request_headers, "Host", &h, true));
        if let Err(why) = put {
            imp.skip(format!("service {key}"), "passHostHeader: false", why);
        }
    }
    if !mw.basic_auth.is_empty() && mw.forward_auth.take().is_some() {
        imp.skip(
            at.clone(),
            "basicAuth and forwardAuth",
            "Traefik asks for both; a route of the gateway has one sign-in",
        );
        ok = false;
    }
    // Left out, the router's paths would be served by a broader one: it
    // answers 403 instead.
    if !ok {
        imp.skip(
            at.clone(),
            "the router",
            "a protection it needs was not converted: it answers 403 until you add it by hand",
        );
    }

    let all = schemes
        .iter()
        .flat_map(|tls| alts.iter().map(|a| (*tls, a.clone())));
    let listed = r["middlewares"].as_array().map_or(0, Vec::len);
    for (tls, mut alt) in all {
        let steps = alt.hosts.len() * (seen.claims.len() / 256 + listed / 16);
        if !(imp.charge(steps) && imp.charge_lists(&mw)) {
            return;
        }
        // A redirect to HTTPS has nothing to do on HTTPS.
        let redirect_https = redirect_https.filter(|_| !tls);
        if alt.hosts.is_empty() {
            imp.skip(
                at.clone(),
                told(rule),
                "routers without Host() match every host: add a catch-all route by hand",
            );
            if guarded {
                seen.all_closed = true;
            } else if let Some(code) = moves.filter(|_| !tls) {
                // It comes before those with names that are still to come.
                alt.hosts = seen.open_later(&alt, None, imp);
                seen.claims.push(Claim::of(&alt, None, false));
                send_to_https(&at, code, alt, imp, seen);
            }
            continue;
        }
        if guarded && alt.inside && alt.regex.is_some() {
            imp.skip(
                at.clone(),
                format!("PathPrefix {}", alt.prefix),
                "in Traefik this also covers paths that only begin with it (/admin covers /administrator); the gateway matches whole path segments, so protect such paths by hand if the site has any",
            );
        }
        // What a router with a higher priority answers never came here.
        let mut partly = false;
        let (mut hidden, mut moved) = (Vec::new(), Vec::new());
        let mut hosts = std::mem::take(&mut alt.hosts);
        hosts.retain(|h| {
            let (mut whole, mut sent) = (false, false);
            for c in &seen.claims {
                match c.covers(tls, h, &alt) {
                    Some(true) if c.some => sent = true,
                    Some(true) => whole = true,
                    // On the same path the gateway, too, tries the route
                    // with methods first.
                    Some(false) => {
                        partly |= c.protected
                            && c.middlewares != r["middlewares"]
                            && !(alt.methods.is_empty()
                                && c.prefix == alt.prefix
                                && c.exact == alt.exact);
                    }
                    None => {}
                }
            }
            if whole {
                hidden.push(h.clone());
            } else if sent {
                moved.push(h.clone());
            }
            !(whole || sent)
        });
        alt.hosts = hosts;
        if !hidden.is_empty() {
            imp.skip(
                at.clone(),
                format!("{} {}", hidden.join(", "), alt.prefix),
                "another router comes first for these requests in Traefik (a higher priority, or the same one): left out",
            );
        }
        if !moved.is_empty() {
            imp.skip(
                at.clone(),
                format!("{} {}", moved.join(", "), alt.prefix),
                "another router comes first here and sends some of these requests to HTTPS. Which ones is not known, so all of them are sent there, and this router is left out",
            );
        }
        if alt.hosts.is_empty() {
            continue;
        }
        seen.claims.extend(alt.hosts.iter().map(|h| Claim {
            tls,
            host: Some(h.clone()),
            prefix: alt.prefix.clone(),
            exact: alt.exact,
            regex: alt.regex.clone(),
            methods: alt.methods.clone(),
            protected: guarded,
            middlewares: r["middlewares"].clone(),
            some: false,
        }));
        if partly {
            imp.skip(
                at.clone(),
                format!("{} {}", alt.hosts.join(", "), alt.prefix),
                "a protected router with a higher priority answers some methods here: the route answers 403 until you convert it by hand",
            );
        }
        let ok = ok && !partly;
        if ok && let Some((w, code)) = &redirect_www {
            for host in std::mem::take(&mut alt.hosts) {
                if !imp.charge_lists(&mw) {
                    return;
                }
                let (action, mw) = match w.target(&host) {
                    Some(to) => (Action::Redirect { to, status: *code }, mw.clone()),
                    None => {
                        imp.skip(
                            at.clone(),
                            format!("{host}: redirectRegex"),
                            "the expression does not match this host, which Traefik then serves unredirected: the route answers 403 until you convert it by hand",
                        );
                        (Action::Respond(403), Mw::default())
                    }
                };
                imp.add_site(Site {
                    at: at.clone(),
                    hosts: vec![host],
                    tls,
                    forwarded: None,
                    locations: vec![Location {
                        begins: None,
                        at: at.clone(),
                        prefix: alt.prefix.clone(),
                        exact: alt.exact,
                        regex: alt.regex.clone(),
                        taken: alt.taken(),
                        priority: 0,
                        methods: alt.methods.clone(),
                        action,
                        mw,
                    }],
                });
            }
            continue;
        }
        let action = match (redirect_https, &group) {
            _ if !ok => Action::Respond(403),
            (Some(code), _) => Action::RedirectHttps(code),
            (None, Some(g)) => {
                match change.as_ref().map(|c| c.at(&alt.prefix, alt.exact)) {
                    Some(Ok(rewrite)) => Action::Proxy {
                        group: g.clone(),
                        rewrite: Some(rewrite),
                    },
                    Some(Err(p)) => {
                        // Left out, a broader router would serve these
                        // paths without this router's protection.
                        imp.skip(
                            at.clone(),
                            format!("stripPrefix {p}"),
                            "it does not match the rule's PathPrefix: the route answers 403 until you convert it by hand",
                        );
                        Action::Respond(403)
                    }
                    None => Action::Proxy {
                        group: g.clone(),
                        rewrite: None,
                    },
                }
            }
            (None, None) => Action::Respond(503),
        };
        let taken = alt.taken();
        imp.add_site(Site {
            at: at.clone(),
            hosts: alt.hosts,
            tls,
            forwarded: None,
            locations: vec![Location {
                begins: None,
                at: at.clone(),
                prefix: alt.prefix,
                exact: alt.exact,
                regex: alt.regex,
                taken,
                priority: 0,
                methods: alt.methods,
                action,
                mw: mw.clone(),
            }],
        });
    }
}

/// A middleware that changes the path.
enum PathChange {
    /// Takes this prefix off.
    Strip(String),
    /// Puts this one before it.
    Add(String),
    Rewrite(super::Rewrite),
}

impl PathChange {
    /// What it does to the paths of a router's rule. Fails with a prefix to
    /// take off that is not the rule's.
    fn at(&self, prefix: &str, exact: bool) -> Result<super::Rewrite, String> {
        Ok(match self {
            Self::Strip(p) if p == prefix && !exact => super::Rewrite::Matched("/".into()),
            Self::Strip(p) => return Err(p.clone()),
            Self::Add(p) if prefix == "/" => super::Rewrite::Matched(p.clone()),
            Self::Add(p) => super::Rewrite::Matched(format!("{p}{prefix}")),
            Self::Rewrite(r) => r.clone(),
        })
    }
}

fn path_change(kind: &str, cfg: &Value, imp: &mut Import) -> Result<PathChange, String> {
    let valid = |p: &str| {
        ployrix_gateway_config::check_path_prefix(p)
            .map(|()| p.to_owned())
            .map_err(|e| format!("the path {p:?} {e}"))
    };
    let text = |field: &str| {
        cfg[field]
            .as_str()
            .ok_or_else(|| format!("has no readable {field}"))
    };
    match kind {
        "stripPrefix" => match cfg["prefixes"].as_array().map(Vec::as_slice) {
            Some([Value::String(p)]) => Ok(PathChange::Strip(prefix_of(p))),
            _ => Err("only one strip prefix is converted".into()),
        },
        "addPrefix" => {
            // Traefik puts the missing `/` there itself.
            let p = text("prefix")?.trim_matches('/');
            valid(&format!("/{p}")).map(PathChange::Add)
        }
        "replacePath" => {
            let p = text("path")?;
            let checked = p.strip_suffix('/').filter(|p| !p.is_empty()).unwrap_or(p);
            valid(checked)?;
            Ok(PathChange::Rewrite(super::Rewrite::Whole(p.to_owned())))
        }
        "stripPrefixRegex" => match cfg["regex"].as_array().map(Vec::as_slice) {
            // The expression counts where the path begins with it.
            Some([Value::String(x)]) => found(&format!("^(?:{x})"), "", imp),
            _ => Err("only one expression is converted".into()),
        },
        _ => found(text("regex")?, text("replacement")?, imp),
    }
}

/// `with` in place of what `regex` finds, both as Traefik reads them.
fn found(regex: &str, with: &str, imp: &mut Import) -> Result<PathChange, String> {
    let regex = imp.path_regex(regex)?;
    let with = template(with);
    let r = ployrix_gateway_config::path_replace::Replacement::new(&regex, &with)
        .map_err(|(field, why)| format!("{field}: {why}"))?;
    if !r.matches_once() {
        return Err("Traefik replaces every place the expression is found in, the gateway the first: begin it with ^ or end it with $".into());
    }
    Ok(PathChange::Rewrite(super::Rewrite::Found { regex, with }))
}

/// A replacement in Go's notation, where `$1x` names a part `1x`, in the
/// gateway's, where it is part 1 and an `x`.
fn template(with: &str) -> String {
    let mut out = String::with_capacity(with.len());
    let mut rest = with;
    while let Some((before, after)) = rest.split_once('$') {
        out.push_str(before);
        rest = after;
        if let Some(after) = rest.strip_prefix('$') {
            out.push_str("$$");
            rest = after;
        } else if rest.starts_with('{') {
            out.push('$');
        } else {
            let name = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            // One that names nothing is a `$` there.
            out.push_str(if name == 0 { "$$" } else { "" });
            if name > 0 {
                out.push_str(&format!("${{{}}}", &rest[..name]));
            }
            rest = &rest[name..];
        }
    }
    out.push_str(rest);
    out
}

/// A `redirectRegex` the gateway can express: www to the apex, path and
/// query kept.
#[derive(Debug, Clone, PartialEq)]
enum WwwRedirect {
    /// `^https?://www\.example\.com/(.*)` to `https://example.com/${1}`.
    To { from: String, origin: String },
    /// `^https?://www\.(.*)` to `https://${1}`: each `www.` host to its
    /// apex.
    StripWww,
}

impl WwwRedirect {
    /// The origin `host` is sent to, if the expression matches it.
    fn target(&self, host: &str) -> Option<String> {
        match self {
            Self::To { from, origin } => (host == from).then(|| origin.clone()),
            Self::StripWww => host
                .strip_prefix("www.")
                .filter(|apex| super::valid_host(apex) && !apex.starts_with("*."))
                .map(|apex| format!("https://{apex}")),
        }
    }
}

fn www_redirect(cfg: &Value) -> Option<WwwRedirect> {
    let regex = cfg["regex"].as_str()?;
    let replacement = cfg["replacement"].as_str()?;
    let rest = regex.strip_prefix("^https?://")?;
    let rest = rest.strip_suffix('$').unwrap_or(rest);
    let group = |r: &str| matches!(r, "(.*)" | "(.+)");
    let captured = |r: &str| matches!(r, "${1}" | "$1");
    if let Some(any) = rest.strip_prefix("www\\.")
        && group(any)
    {
        return replacement
            .strip_prefix("https://")
            .filter(|r| captured(r))
            .map(|_| WwwRedirect::StripWww);
    }
    // `www\.example\.com/(.*)`: a literal host, then the whole path.
    let (host, path) = rest.split_once('/')?;
    if !group(path) {
        return None;
    }
    let from = host.replace("\\.", ".");
    if from.contains('\\') || !super::valid_host(&from) || from.starts_with("*.") {
        return None;
    }
    let to = replacement.strip_prefix("https://")?;
    let (apex, tail) = to.split_once('/')?;
    (captured(tail)
        && super::valid_host(apex)
        && !apex.starts_with("*.")
        && from == format!("www.{apex}"))
    .then(|| WwwRedirect::To {
        from,
        origin: format!("https://{apex}"),
    })
}

/// The CORS policy of a `headers` middleware; `None` when it has none.
fn cors(cfg: &Value) -> Option<Result<ployrix_gateway_config::Cors, String>> {
    let has = |k: &str| match &cfg[k] {
        Value::Null | Value::Bool(false) => false,
        Value::Array(a) => !a.is_empty(),
        _ => true,
    };
    if has("accessControlAllowOriginListRegex") {
        return Some(Err(
            "origins given as regular expressions are not converted: list them in the route's cors.allow_origins (https://*.example.com takes every subdomain)".into(),
        ));
    }
    if !has("accessControlAllowOriginList") {
        return cfg
            .as_object()
            .is_some_and(|o| o.keys().any(|k| k.starts_with("accessControl") && has(k)))
            .then(|| Err("no allowed origins, so browsers got no permission there either".into()));
    }
    let list = |k: &str| -> Vec<String> {
        cfg[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let origins = list("accessControlAllowOriginList");
    // Traefik compares the text, so such an entry matched no site.
    if let Some(o) = origins.iter().find(|o| {
        matches!(
            ployrix_gateway_config::CorsOrigin::parse(o),
            Ok(ployrix_gateway_config::CorsOrigin::Subdomains { .. })
        )
    }) {
        return Some(Err(format!(
            "{o} is no wildcard in Traefik but would be one here: set the route's cors by hand"
        )));
    }
    let c = ployrix_gateway_config::Cors {
        allow_origins: origins,
        allow_methods: list("accessControlAllowMethods"),
        allow_headers: list("accessControlAllowHeaders"),
        expose_headers: list("accessControlExposeHeaders"),
        allow_credentials: cfg["accessControlAllowCredentials"].as_bool() == Some(true),
        max_age_seconds: cfg["accessControlMaxAge"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0)
            .min(ployrix_gateway_config::MAX_CORS_AGE_SECONDS),
    };
    Some(match c.problems().first() {
        None => Ok(c),
        Some(e) => Err(format!(
            "{}: {}; browsers get no permission until you set the route's cors by hand",
            e.path.trim_start_matches(".cors."),
            e.message
        )),
    })
}

/// A `rateLimit` middleware as the gateway's rate limit: `None` when it
/// limits nothing (`average` 0).
fn rate_limit(cfg: &Value, router: &str) -> Result<Option<super::RateLimit>, String> {
    let n = |k: &str, default: u64| match cfg.get(k) {
        None => Some(default),
        Some(v) => v.as_u64(),
    };
    let (Some(average), Some(burst)) = (n("average", 0), n("burst", 1)) else {
        return Err("average and burst must be whole numbers".into());
    };
    if average == 0 {
        return Ok(None);
    }
    let period = match cfg.get("period") {
        None => Some(1),
        Some(Value::String(p)) => {
            let (num, unit) = p.split_at(p.find(|c: char| !c.is_ascii_digit()).unwrap_or(p.len()));
            let mult = match unit {
                "s" | "" => Some(1),
                "m" => Some(60),
                "h" => Some(3_600),
                _ => None,
            };
            num.parse::<u64>()
                .ok()
                .zip(mult)
                .map(|(a, b)| a.saturating_mul(b))
        }
        Some(_) => None,
    };
    let Some(period) =
        period.filter(|p| (1..=u64::from(super::MAX_RATE_PERIOD_SECONDS)).contains(p))
    else {
        return Err(format!(
            "only periods of whole seconds up to {} s are converted: the router answers 403 until you add the limit by hand",
            super::MAX_RATE_PERIOD_SECONDS
        ));
    };
    // The client address only: a header, the host or a forwarded address
    // counts other buckets.
    if let Some(sc) = cfg.get("sourceCriterion") {
        let plain = sc.as_object().is_some_and(|o| {
            o.iter().all(|(k, v)| {
                k == "ipStrategy"
                    && v.as_object().is_some_and(|s| {
                        s.iter().all(|(k, v)| k == "depth" && v.as_u64() == Some(0))
                    })
            })
        });
        if !plain {
            return Err("only limits per client address are converted (sourceCriterion): the router answers 403 until you add the limit by hand".into());
        }
    }
    let max = u64::from(super::MAX_RATE);
    if average > max || burst > max {
        return Err(format!("average and burst above {max} are not converted"));
    }
    Ok(Some(super::RateLimit {
        average: u32::try_from(average).unwrap_or(super::MAX_RATE),
        burst: u32::try_from(burst.max(1)).unwrap_or(super::MAX_RATE),
        period_seconds: u32::try_from(period).unwrap_or(1),
        bucket: format!("router {router}"),
    }))
}

/// A `forwardAuth` middleware; its service becomes a group of its own.
/// `Err` says why the protection cannot be kept.
fn forward_auth(cfg: &Value, name: &str, imp: &mut Import) -> Result<ForwardAuth, String> {
    let address = cfg["address"].as_str().unwrap_or_default();
    let (rest, scheme) = match (
        address.strip_prefix("http://"),
        address.strip_prefix("https://"),
    ) {
        (Some(rest), _) => (rest, ""),
        (_, Some(rest)) => (rest, "https://"),
        _ => return Err("forwardAuth: its address is not http(s)://host[:port]/path".into()),
    };
    let (host, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if host.is_empty() || host.contains(['@', '?', '#']) {
        return Err("forwardAuth: its address is not http(s)://host[:port]/path".into());
    }
    let target = server(host, scheme);
    if !matches!(&cfg["authResponseHeadersRegex"], Value::Null)
        && cfg["authResponseHeadersRegex"] != ""
    {
        // Left out, visitors could send those headers themselves.
        return Err("forwardAuth: authResponseHeadersRegex is not converted: list the headers by name in authResponseHeaders".into());
    }
    let at = format!("middleware {name}");
    for k in [
        "authRequestHeaders",
        "addAuthCookiesToResponse",
        "trustForwardHeader",
        "forwardBody",
        "headerField",
    ] {
        let set = match &cfg[k] {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            _ => true,
        };
        if set {
            imp.skip(
                at.clone(),
                k,
                "not converted: the gateway decides itself what the service is told and takes over only the headers listed in response_headers",
            );
        }
    }
    if !scheme.is_empty() && cfg["tls"].as_object().is_some_and(|t| !t.is_empty()) {
        imp.skip(
            at.clone(),
            "forwardAuth.tls",
            "set the upstream's tls block by hand (ca, pins, client_certificate): until its certificate passes, the routes stay closed",
        );
    }
    // Not a name a service has: its group would be asked instead.
    let group = format!("forwardAuth {name}");
    let targets = vec![(target, 1)];
    match imp.groups.iter().find(|g| g.name == group) {
        Some(g) if g.targets != targets => {
            return Err("forwardAuth: another backend has its name".into());
        }
        Some(_) => {}
        None => imp.add_group(Group {
            name: group.clone(),
            targets,
            ..Group::default()
        }),
    }
    Ok(ForwardAuth {
        group,
        path: path.to_owned(),
        response_headers: cfg["authResponseHeaders"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    })
}

/// The group for a service, added on first use.
fn service(svc: &str, router: &str, refs: &Refs<'_>, imp: &mut Import) -> Option<String> {
    let at = format!("service {svc}");
    if svc.ends_with("@internal") {
        imp.skip(
            at,
            svc,
            "Traefik's own services (dashboard, API) have no counterpart",
        );
        return None;
    }
    let Some((key, def)) = lookup(refs.services, svc, router) else {
        imp.skip(at, svc, "not found in the configuration");
        return None;
    };
    // By its full name: two providers may each have an `app`.
    if let Some(group) = imp.services.get(key) {
        return Some(group.clone());
    }
    let name = key.split('@').next().unwrap_or(key).to_owned();
    let Some(lb) = def.get("loadBalancer") else {
        imp.skip(
            at,
            svc,
            "only loadBalancer services are converted (not weighted, mirroring or failover)",
        );
        return None;
    };
    let mut targets = Vec::new();
    let urls = || lb["servers"].as_array().into_iter().flatten();
    let https = urls().any(|s| s["url"].as_str().is_some_and(|u| u.starts_with("https://")));
    for s in urls() {
        let url = s["url"].as_str().unwrap_or_default();
        let plain = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("h2c://"));
        if https && plain.is_some() {
            imp.skip(
                at.clone(),
                url,
                "other servers of this service are https://: all targets of an upstream must be, so this one is left out",
            );
            continue;
        }
        let found = plain
            .map(|rest| (rest, ""))
            .or_else(|| url.strip_prefix("https://").map(|rest| (rest, "https://")));
        match found {
            Some((rest, scheme)) => {
                let host = server(rest.split('/').next().unwrap_or(rest), scheme);
                let weight = s["weight"]
                    .as_u64()
                    .map_or(1, |w| u32::try_from(w).unwrap_or(1000));
                targets.push((host, weight.max(1)));
            }
            None => imp.skip(
                at.clone(),
                url,
                "only http:// and https:// backends are converted",
            ),
        }
    }
    let health_check = lb
        .get("healthCheck")
        .and_then(|h| health_check(h, https, &at, imp));
    let balancing = match lb["strategy"].as_str() {
        Some("hrw") => Some("consistent_hash"),
        // Slow targets get less without a setting.
        Some(s @ ("p2c" | "leasttime")) => {
            imp.default_applies(at.clone(), format!("strategy {s}"));
            None
        }
        _ => None,
    };
    let sticky = lb.pointer("/sticky/cookie").map(|c| {
        if c["sameSite"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("none"))
        {
            imp.skip(
                at.clone(),
                "sticky.cookie.sameSite",
                "the gateway's cookie is SameSite=Lax: inside other websites' frames visitors are not kept on a target",
            );
        }
        super::sticky(c["name"].as_str(), c["maxAge"].as_u64())
    });
    let tls = https
        .then(|| lb["serversTransport"].as_str())
        .flatten()
        .and_then(|t| transport(t, key, refs, &at, imp));
    let name = imp.add_named(Group {
        name,
        targets,
        balancing,
        sticky,
        tls,
        health_check,
        ..Group::default()
    });
    imp.services.insert(key.clone(), name.clone());
    Some(name)
}

/// The host the servers of a service are asked for when it does not pass on
/// the visitor's (`passHostHeader: false`): their own.
fn own_host(lb: &Value) -> Option<Result<String, &'static str>> {
    let passes = &lb["passHostHeader"];
    // Labels have it as text.
    if passes.as_bool() != Some(false) && passes.as_str() != Some("false") {
        return None;
    }
    let hosts: BTreeSet<String> = (lb["servers"].as_array().into_iter().flatten())
        .filter_map(|s| s["url"].as_str())
        .map(|u| {
            let u = u.strip_prefix("h2c://").unwrap_or(u);
            let u = u.strip_prefix("http://").unwrap_or(u);
            let (scheme, rest) = match u.strip_prefix("https://") {
                Some(rest) => ("https://", rest),
                None => ("", u),
            };
            let host = rest.split('/').next().unwrap_or(rest);
            super::host_of(&format!("{scheme}{host}"))
        })
        .collect();
    let mut hosts = hosts.into_iter();
    Some(match (hosts.next(), hosts.next()) {
        (Some(h), None) => Ok(h),
        _ => Err("its servers have different names: set the header Host of the route by hand"),
    })
}

/// A service's `healthCheck`. What cannot be taken over is reported.
fn health_check(
    h: &Value,
    https: bool,
    at: &str,
    imp: &mut Import,
) -> Option<ployrix_gateway_config::HealthCheck> {
    // Labels have numbers as text.
    let number = |k: &str| {
        let v = &h[k];
        v.as_u64().or_else(|| v.as_str()?.parse().ok())
    };
    let other_kind = h["mode"].as_str().is_some_and(|m| m != "http")
        || h["scheme"]
            .as_str()
            .is_some_and(|s| (s == "https") != https)
        || h["method"].as_str().is_some_and(|m| m != "GET");
    let check = (!other_kind)
        .then(|| {
            super::health_check(
                h["path"].as_str()?,
                Some(milliseconds(&h["interval"]).unwrap_or(30_000)),
                Some(milliseconds(&h["timeout"]).unwrap_or(5_000)),
            )
        })
        .flatten();
    let Some(mut check) = check else {
        imp.skip(at, "healthCheck", "set this on the upstream by hand");
        return None;
    };
    check.port = number("port").and_then(|p| u16::try_from(p).ok());
    if let Some(host) = h["hostname"].as_str().filter(|h| !h.is_empty()) {
        check.host = super::check_host(host);
        if check.host.is_none() {
            imp.skip(at, "healthCheck.hostname", super::NO_CHECK_HOST);
        }
    }
    if let Some(status) = number("status").filter(|s| *s != 0) {
        check.expect_status = status.to_string().parse().ok();
        if check.expect_status.is_none() {
            imp.skip(at, "healthCheck.status", super::NO_SUCH_STATUS);
        }
    }
    if h.get("headers").is_some() {
        imp.skip(
            at,
            "healthCheck.headers",
            "checks send no headers of their own",
        );
    }
    Some(check)
}

/// A duration as Go writes it (`1m30s`), or a number of seconds.
fn milliseconds(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return n.checked_mul(1_000);
    }
    let mut rest = v.as_str()?;
    if let Ok(n) = rest.parse::<u64>() {
        return n.checked_mul(1_000);
    }
    let mut sum = 0u64;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let of = match &rest[..unit] {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            _ => return None,
        };
        sum = sum.checked_add(n.checked_mul(of)?)?;
        rest = &rest[unit..];
    }
    Some(sum)
}

/// A server's host as a target address, its port added when it has none.
fn server(host: &str, scheme: &str) -> String {
    if !scheme.is_empty() || (host.contains(':') && !host.ends_with(']')) {
        format!("{scheme}{host}")
    } else {
        format!("{host}:80")
    }
}

/// How the `serversTransport` named `name` recognizes the servers. What
/// cannot be taken over is reported: their certificates are then checked by
/// the usual rules.
fn transport(
    name: &str,
    svc: &str,
    refs: &Refs<'_>,
    at: &str,
    imp: &mut Import,
) -> Option<ployrix_gateway_config::UpstreamTls> {
    let Some((_, t)) = lookup(refs.transports, name, svc) else {
        imp.skip(
            at,
            format!("serversTransport {name}"),
            "not found in the configuration: set the upstream's tls block by hand if its certificate is a private one",
        );
        return None;
    };
    let mut out = ployrix_gateway_config::UpstreamTls {
        server_name: t["serverName"]
            .as_str()
            .filter(|n| !n.is_empty())
            .map(str::to_owned),
        ..Default::default()
    };
    // Each authority is PEM text, or a file on Traefik's machine.
    let (pem, files): (Vec<_>, Vec<_>) = t["rootCAs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .partition(|c| c.contains("-----BEGIN CERTIFICATE-----"));
    if !pem.is_empty() {
        out.ca = Some(pem.join("\n"));
    }
    if !files.is_empty() {
        imp.skip(
            at,
            "serversTransport.rootCAs",
            "files are not read: paste the authority's certificate into the upstream's tls.ca. Until then every authority this system knows is trusted instead of that one, and a certificate that only it signed fails",
        );
    }
    if t["insecureSkipVerify"] == true {
        imp.skip(
            at,
            "serversTransport.insecureSkipVerify",
            "not converted: the gateway always checks the certificate; for a private or self-signed one set tls.ca or tls.pins on the upstream, or its requests fail",
        );
    }
    for k in t.as_object().into_iter().flatten().map(|(k, _)| k.as_str()) {
        if !matches!(k, "serverName" | "rootCAs" | "insecureSkipVerify") {
            imp.skip(
                at,
                format!("serversTransport.{k}"),
                "not converted (the gateway's certificate for its applications is the upstream's tls.client_certificate)",
            );
        }
    }
    (out != ployrix_gateway_config::UpstreamTls::default()).then_some(out)
}

/// A parsed rule.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Expr {
    Call(String, Vec<String>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
enum T {
    Id(String),
    Str(String),
    Open,
    Close,
    Comma,
    And,
    Or,
    Not,
}

fn lex(rule: &str) -> Result<Vec<T>, String> {
    if rule.len() > MAX_RULE {
        return Err("the rule is too long".into());
    }
    let mut out = Vec::new();
    let mut it = rule.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            c if c.is_whitespace() => {}
            '(' => out.push(T::Open),
            ')' => out.push(T::Close),
            ',' => out.push(T::Comma),
            '!' => out.push(T::Not),
            '&' if it.next() == Some('&') => out.push(T::And),
            '|' if it.next() == Some('|') => out.push(T::Or),
            '`' | '"' => {
                let mut s = String::new();
                loop {
                    match it.next() {
                        Some(q) if q == c => break,
                        Some(ch) => s.push(ch),
                        None => return Err("unterminated string".into()),
                    }
                }
                out.push(T::Str(s));
            }
            c if c.is_ascii_alphabetic() => {
                let mut s = String::from(c);
                while let Some(&n) = it.peek() {
                    if !n.is_ascii_alphanumeric() {
                        break;
                    }
                    s.push(n);
                    it.next();
                }
                out.push(T::Id(s));
            }
            c => return Err(format!("unexpected '{c}'")),
        }
    }
    Ok(out)
}

/// A rule as the report names it: what a header or a parameter has to be can
/// be a secret, and `…` stands for it.
fn told(rule: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(rule.len()), rule);
    let mut asks = false;
    while let Some(at) = rest.find(['`', '"']) {
        let (before, text) = rest.split_at(at);
        out.push_str(before);
        let (quote, text) = text.split_at(1);
        let (text, after) = text.split_once(quote).unwrap_or((text, ""));
        let first = before.trim_end().strip_suffix('(');
        if let Some(before) = first {
            let of = |c: char| !c.is_ascii_alphanumeric();
            let name = before.trim_end().rsplit(of).next().unwrap_or_default();
            let name = name.to_ascii_lowercase();
            asks = name.starts_with("header") || name.starts_with("query");
        }
        // Traefik 2 has a parameter and its value in one text.
        match text.split_once('=') {
            _ if !asks => out.extend([quote, text, quote]),
            _ if first.is_none() => out.push('…'),
            Some((name, _)) => out.extend([quote, name, "=…", quote]),
            None => out.extend([quote, text, quote]),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(super) fn parse_rule(rule: &str) -> Result<Expr, String> {
    let toks = lex(rule)?;
    let mut p = 0;
    let e = or(&toks, &mut p, 0)?;
    if p != toks.len() {
        return Err("unexpected text after the rule".into());
    }
    Ok(e)
}

fn or(t: &[T], p: &mut usize, d: usize) -> Result<Expr, String> {
    let mut e = and(t, p, d)?;
    while t.get(*p) == Some(&T::Or) {
        *p += 1;
        e = Expr::Or(Box::new(e), Box::new(and(t, p, d)?));
    }
    Ok(e)
}

fn and(t: &[T], p: &mut usize, d: usize) -> Result<Expr, String> {
    let mut e = unary(t, p, d)?;
    while t.get(*p) == Some(&T::And) {
        *p += 1;
        e = Expr::And(Box::new(e), Box::new(unary(t, p, d)?));
    }
    Ok(e)
}

fn unary(t: &[T], p: &mut usize, d: usize) -> Result<Expr, String> {
    if d > 32 {
        return Err("the rule is nested too deeply".into());
    }
    match t.get(*p) {
        Some(T::Not) => {
            *p += 1;
            Ok(Expr::Not(Box::new(unary(t, p, d + 1)?)))
        }
        Some(T::Open) => {
            *p += 1;
            let e = or(t, p, d + 1)?;
            if t.get(*p) != Some(&T::Close) {
                return Err("missing ')'".into());
            }
            *p += 1;
            Ok(e)
        }
        Some(T::Id(name)) => {
            *p += 1;
            if t.get(*p) != Some(&T::Open) {
                return Err(format!("{name} needs arguments"));
            }
            *p += 1;
            let mut args = Vec::new();
            loop {
                match t.get(*p) {
                    Some(T::Str(s)) => {
                        args.push(s.clone());
                        *p += 1;
                    }
                    Some(T::Close) => {
                        *p += 1;
                        break;
                    }
                    _ => return Err(format!("bad arguments to {name}")),
                }
                match t.get(*p) {
                    Some(T::Comma) => *p += 1,
                    Some(T::Close) => {
                        *p += 1;
                        break;
                    }
                    _ => return Err(format!("bad arguments to {name}")),
                }
            }
            Ok(Expr::Call(name.clone(), args))
        }
        _ => Err("expected a matcher".into()),
    }
}

/// One way a rule can match.
#[derive(Debug, Clone, Default, PartialEq)]
struct Alt {
    hosts: Vec<String>,
    prefix: String,
    exact: bool,
    regex: Option<String>,
    methods: Vec<String>,
    path_set: bool,
    /// The prefix goes on inside a name: `/admin` is `/administrator` too.
    inside: bool,
}

impl Alt {
    /// Every path it takes in Traefik, where the prefix takes less.
    fn taken(&self) -> Option<String> {
        (self.inside && self.regex.is_none()).then(|| format!("^{}", super::quoted(&self.prefix)))
    }
}

/// The rule as alternatives (disjunctive form), each with hosts, one path
/// and methods.
fn alternatives(e: &Expr, imp: &mut Import) -> Result<Vec<Alt>, String> {
    let terms = dnf(e)?;
    let mut out: Vec<Alt> = Vec::new();
    for term in terms {
        let mut a = Alt {
            prefix: "/".into(),
            ..Alt::default()
        };
        let mut hosts: Option<Vec<String>> = None;
        for (name, args) in term {
            match name.as_str() {
                "Host" => {
                    let h: Vec<String> = args.iter().map(|s| s.to_ascii_lowercase()).collect();
                    hosts = Some(match hosts {
                        None => h,
                        Some(prev) => prev.into_iter().filter(|x| h.contains(x)).collect(),
                    });
                }
                "PathPrefix" | "Path" if args.len() == 1 => {
                    if a.path_set {
                        return Err("two paths in one condition".into());
                    }
                    a.path_set = true;
                    a.exact = name == "Path";
                    a.prefix = if a.exact {
                        args[0].clone()
                    } else {
                        prefix_of(&args[0])
                    };
                    a.inside = !a.exact && !args[0].ends_with('/');
                    if !a.prefix.starts_with('/') || a.prefix.contains('{') {
                        return Err("path patterns are not converted".into());
                    }
                }
                "PathRegexp" if args.len() == 1 => {
                    if a.regex.is_some() {
                        return Err("two path expressions in one condition".into());
                    }
                    let x = imp.path_regex(&args[0]);
                    a.regex = Some(x.map_err(|e| format!("PathRegexp: {e}"))?);
                }
                "Method" => a
                    .methods
                    .extend(args.iter().map(|m| m.to_ascii_uppercase())),
                other => return Err(format!("{other}() is not converted")),
            }
        }
        if a.exact && a.regex.is_some() {
            return Err("an exact path with an expression".into());
        }
        a.hosts = hosts.unwrap_or_default();
        // Alternatives that differ only in hosts become one.
        match out.iter_mut().find(|o| {
            (&o.prefix, o.exact, &o.regex, &o.methods, o.inside)
                == (&a.prefix, a.exact, &a.regex, &a.methods, a.inside)
        }) {
            Some(o) => {
                for h in a.hosts {
                    if !o.hosts.contains(&h) {
                        o.hosts.push(h);
                    }
                }
            }
            None => out.push(a),
        }
    }
    Ok(out)
}

type Term = Vec<(String, Vec<String>)>;

fn dnf(e: &Expr) -> Result<Vec<Term>, String> {
    let out = match e {
        Expr::Call(n, args)
            if matches!(n.as_str(), "Host" | "PathPrefix" | "Path") && args.len() > 1 =>
        {
            // Traefik v2: several values are alternatives.
            if n == "Host" {
                vec![vec![(n.clone(), args.clone())]]
            } else {
                args.iter()
                    .map(|a| vec![(n.clone(), vec![a.clone()])])
                    .collect()
            }
        }
        Expr::Call(n, args) => vec![vec![(n.clone(), args.clone())]],
        Expr::Or(a, b) => {
            let mut v = dnf(a)?;
            v.extend(dnf(b)?);
            v
        }
        Expr::And(a, b) => {
            let (l, r) = (dnf(a)?, dnf(b)?);
            let mut v = Vec::new();
            for x in &l {
                for y in &r {
                    let mut t = x.clone();
                    t.extend(y.iter().cloned());
                    v.push(t);
                }
            }
            v
        }
        Expr::Not(_) => return Err("negations (!) are not converted".into()),
    };
    if out.len() > MAX_ALTERNATIVES {
        return Err("the rule has too many alternatives".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {

    #[test]
    fn header_rules_do_here_what_they_do_there() {
        let with = |lb: Value, host: Option<&str>| {
            let mut headers = serde_json::json!({"customRequestHeaders": {"X-A": "1", "X-B": ""},
                "customResponseHeaders": {"Server": "", "Connection": "x"}});
            if let Some(h) = host {
                headers["customRequestHeaders"]["Host"] = h.into();
            }
            let doc = serde_json::json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": ["h"]}},
                "middlewares": {"h": {"headers": headers}},
                "services": {"s": {"loadBalancer": lb}}}});
            let imp = read(&doc.to_string()).expect("reads");
            let mw = &imp.sites[0].locations[0].mw;
            assert_eq!(
                mw.response_headers.get("Server").map(String::as_str),
                Some("")
            );
            assert_eq!(mw.response_headers.len(), 1, "Connection is the gateway's");
            assert_eq!(mw.request_headers.get("X-B").map(String::as_str), Some(""));
            // (One of them for all of Traefik: entry points may have rules.)
            let said = imp.skipped.iter().filter(|s| !s.harmless);
            (mw.request_headers.get("Host").cloned(), said.count())
        };
        let of = |lb: Value| with(lb, None);
        // The application's own host comes after the middlewares.
        for (passes, want) in [(true, "other.test"), (false, "app.test")] {
            let lb = serde_json::json!({"passHostHeader": passes, "servers": [{"url": "http://app.test"}]});
            assert_eq!(with(lb, Some("other.test")).0.as_deref(), Some(want));
        }
        let servers = |urls: &[&str]| {
            urls.iter()
                .map(|u| serde_json::json!({"url": u}))
                .collect::<Vec<_>>()
        };
        let passes = |p: Value, urls: &[&str]| {
            of(serde_json::json!({"passHostHeader": p, "servers": servers(urls)}))
        };
        assert_eq!(passes(true.into(), &["http://app.test"]), (None, 2));
        for no in [false.into(), "false".into()] {
            let (host, said) = passes(no, &["http://app.test:80/", "http://app.test"]);
            assert_eq!((host.as_deref(), said), (Some("app.test"), 2));
        }
        assert_eq!(
            passes(false.into(), &["http://10.0.0.1:1", "http://10.0.0.2:1"]),
            (None, 3)
        );
    }

    #[test]
    fn health_checks_and_strategies_are_taken_over_or_reported() {
        let one = |lb: Value| {
            let mut lb = lb;
            if lb.get("servers").is_none() {
                lb["servers"] = serde_json::json!([{"url": "http://10.0.0.1:80"}]);
            }
            let doc = serde_json::json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "s"}},
                "services": {"s": {"loadBalancer": lb}}}});
            let imp = read(&doc.to_string()).expect("read");
            let report: Vec<_> = imp
                .skipped
                .iter()
                .map(|s| s.what.clone())
                // Said of every router without entry points.
                .filter(|what| what != "middlewares of an entry point")
                .collect();
            (imp.groups[0].clone(), report)
        };
        let (g, report) = one(serde_json::json!({"strategy": "hrw", "healthCheck": {
            "path": "/up", "interval": "1m30s", "timeout": "500ms", "port": "9000",
            "hostname": "app.test", "status": 204, "headers": {"X-A": "b"}}}));
        assert_eq!(g.balancing, Some("consistent_hash"));
        let c = serde_json::to_value(g.health_check.expect("converted")).expect("json");
        for (k, v) in [
            ("path", serde_json::json!("/up")),
            ("interval_ms", serde_json::json!(90_000)),
            ("timeout_ms", serde_json::json!(500)),
            ("port", serde_json::json!(9000)),
            ("host", serde_json::json!("app.test")),
            ("expect_status", serde_json::json!(204)),
        ] {
            assert_eq!(c[k], v, "{k}");
        }
        assert_eq!(report, ["healthCheck.headers"]);
        let (g, report) = one(serde_json::json!({"healthCheck": {
            "path": "/up", "hostname": "App.test:81", "status": 101}}));
        let c = g.health_check.expect("converted");
        assert!(c.host.is_none() && c.expect_status.is_none());
        assert_eq!(report, ["healthCheck.hostname", "healthCheck.status"]);
        for by_hand in [
            serde_json::json!({"mode": "grpc", "path": "/"}),
            serde_json::json!({"scheme": "https", "path": "/"}),
            serde_json::json!({"interval": "5s"}),
            serde_json::json!({"path": "/a?b=1"}),
        ] {
            let (g, report) = one(serde_json::json!({"healthCheck": by_hand}));
            assert!(g.health_check.is_none(), "{by_hand}");
            assert_eq!(report, ["healthCheck"], "{by_hand}");
        }
    }

    #[test]
    fn durations_are_read_as_go_writes_them() {
        for (text, ms) in [
            (serde_json::json!("10s"), Some(10_000)),
            (serde_json::json!("1h2m3s4ms"), Some(3_723_004)),
            (serde_json::json!("15"), Some(15_000)),
            (serde_json::json!(15), Some(15_000)),
            (serde_json::json!("10"), Some(10_000)),
            (serde_json::json!("s"), None),
            (serde_json::json!("1.5s"), None),
            (serde_json::json!("99999999999999999999s"), None),
            (serde_json::json!("5x"), None),
            (Value::Null, None),
        ] {
            assert_eq!(milliseconds(&text), ms, "{text}");
        }
    }

    /// A chain names middlewares of its own provider, whoever uses it: the
    /// password must not turn into another provider's thing of that name.
    #[test]
    fn names_in_a_chain_are_of_its_provider() {
        let read = |auth: &str| {
            super::read(
                &serde_json::json!({"http": {
                    "routers": {"r@docker": {"rule": "Host(`a.test`)", "service": "app",
                        "middlewares": ["chain@file"]}},
                    "services": {"app@docker": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1"}]}}},
                    "middlewares": {
                        "chain@file": {"chain": {"middlewares": ["auth"]}},
                        "auth@docker": {"compress": {}},
                        auth: {"basicAuth": {"users": ["u:$2y$05$abcdefghijklmnopqrstuuJ1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z1Z"]}}}}})
                .to_string(),
            )
            .expect("read")
        };
        let doc = |imp: &super::super::Import| format!("{:?}", imp.sites);
        assert!(
            doc(&read("auth@file")).contains("$2y$05$"),
            "the password is kept"
        );
        // Not there at all: the site is closed, not open.
        let imp = read("auth@other");
        assert!(!doc(&imp).contains("Proxy {"), "{:?}", imp.sites);
    }

    use super::*;

    #[test]
    fn rules_become_alternatives() {
        let a = alternatives(
            &parse_rule("Host(`a.test`) || Host(`b.test`)").expect("p"),
            &mut Import::default(),
        )
        .expect("a");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].hosts, vec!["a.test", "b.test"]);
        let a = alternatives(&parse_rule("(Host(`a.test`) || Host(`B.test`)) && PathPrefix(`/api/`) && Method(`GET`, `POST`)").expect("p"), &mut Import::default()).expect("a");
        assert_eq!(a.len(), 1);
        assert_eq!(
            (
                a[0].prefix.as_str(),
                a[0].methods.len(),
                a[0].hosts[1].as_str()
            ),
            ("/api", 2, "b.test")
        );
        let a = alternatives(
            &parse_rule("Host(`a.test`) && (Path(`/x`) || PathPrefix(`/y`))").expect("p"),
            &mut Import::default(),
        )
        .expect("a");
        assert_eq!(a.len(), 2);
        assert!(a.iter().any(|x| x.exact && x.prefix == "/x"));
        for bad in [
            "HostRegexp(`.+`)",
            "!Host(`a`)",
            "Host(`a`) && Headers(`x`, `y`)",
            "Host(`a`",
            "Host(`a`) &&",
            "Host(`a`) # x",
        ] {
            assert!(
                parse_rule(bad)
                    .and_then(|e| alternatives(&e, &mut Import::default()))
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn reads_dynamic_configuration_and_rawdata() {
        let dynamic = serde_json::json!({"http": {
            "routers": {
                "web": {"rule": "Host(`app.test`)", "entryPoints": ["web"], "service": "app",
                        "middlewares": ["to-https"]},
                "secure": {"rule": "Host(`app.test`) && PathPrefix(`/api`)", "entryPoints": ["websecure"],
                           "service": "app", "tls": {"certResolver": "le"}, "middlewares": ["api"]},
                "dash": {"rule": "Host(`traefik.test`)", "service": "api@internal"},
                "fwd": {"rule": "Host(`auth.test`)", "service": "app", "middlewares": ["sso"]}
            },
            "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}, {"url": "http://app2:8080/"}],
                                                   "healthCheck": {"path": "/health"}}}},
            "middlewares": {
                "to-https": {"redirectScheme": {"scheme": "https", "permanent": true}},
                "api": {"chain": {"middlewares": ["strip", "hdr", "only-lan", "gz", "auth"]}},
                "strip": {"stripPrefix": {"prefixes": ["/api"]}},
                "hdr": {"headers": {"customRequestHeaders": {"X-Env": "prod", "X-Drop": ""}, "stsSeconds": 31536000}},
                "only-lan": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}},
                "gz": {"compress": {}},
                "auth": {"basicAuth": {"users": ["ops:$2y$05$abcdefghijklmnopqrstuuJ0Nf0j1Yw8w3Hn9Gm7Tq2JmQ1kZq2bK"]}},
                "sso": {"forwardAuth": {"address": "https://sso:9000", "authResponseHeadersRegex": "^X-"}}
            }
        }});
        let imp = read(&dynamic.to_string()).expect("read");
        assert_eq!(
            imp.groups[0].targets,
            vec![("10.0.0.1:8080".into(), 1), ("app2:8080".into(), 1)]
        );
        let check = imp.groups[0].health_check.as_ref().expect("converted");
        assert_eq!(
            (check.path.as_str(), check.interval_ms),
            ("/health", 30_000)
        );
        let web = imp
            .sites
            .iter()
            .find(|s| !s.tls && s.hosts == ["app.test"])
            .expect("web");
        assert_eq!(web.locations[0].action, Action::RedirectHttps(301));
        let sec = imp.sites.iter().find(|s| s.tls).expect("secure");
        let l = &sec.locations[0];
        assert_eq!(
            l.action,
            Action::Proxy {
                group: "app".into(),
                rewrite: Some(crate::migrate::Rewrite::Matched("/".into()))
            }
        );
        assert_eq!(
            (l.mw.allow.len(), l.mw.compress, l.mw.basic_auth.len()),
            (1, true, 1)
        );
        assert_eq!(
            l.mw.request_headers.get("X-Env").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            l.mw.request_headers.get("X-Drop").map(String::as_str),
            Some("")
        );
        let by_host = |h: &str| {
            imp.sites
                .iter()
                .find(|s| s.hosts == [h])
                .map(|s| s.locations[0].action.clone())
        };
        // Left out, a router's paths would go to a broader one: one whose
        // protection is not converted answers 403, one without a backend 503.
        assert_eq!(by_host("auth.test"), Some(Action::Respond(403)));
        assert_eq!(by_host("traefik.test"), Some(Action::Respond(503)));
        let report = imp
            .skipped
            .iter()
            .map(|s| format!("{} | {}", s.what, s.reason))
            .collect::<Vec<_>>()
            .join("\n");
        for part in ["api@internal", "forwardAuth", "stsSeconds"] {
            assert!(report.contains(part), "{part} missing in {report}");
        }
        assert!(!report.contains("$2y$"), "hashes never in the report");

        let raw = serde_json::json!({
            "routers": {"app@docker": {"rule": "Host(`r.test`)", "service": "app", "entryPoints": ["web"], "status": "enabled"}},
            "services": {"app@docker": {"loadBalancer": {"servers": [{"url": "http://172.18.0.5:80"}]}, "status": "enabled"}},
            "middlewares": {}
        });
        let imp = read(&raw.to_string()).expect("raw");
        assert_eq!(imp.sites[0].hosts, vec!["r.test"]);
        assert_eq!(imp.groups[0].name, "app");
        assert!(
            read("http:\n  routers: {}")
                .expect_err("yaml")
                .contains("yq -o=json")
        );
    }

    #[test]
    fn rate_limits_per_client_are_converted_and_others_fail_closed() {
        let cfg = |v: serde_json::Value| rate_limit(&v, "r");
        let got = cfg(serde_json::json!({"average": 100, "period": "1m", "burst": 50}))
            .expect("ok")
            .expect("limit");
        assert_eq!((got.average, got.burst, got.period_seconds), (100, 50, 60));
        let got = cfg(serde_json::json!({"average": 10}))
            .expect("ok")
            .expect("limit");
        assert_eq!((got.average, got.burst, got.period_seconds), (10, 1, 1));
        assert_eq!(cfg(serde_json::json!({"average": 0})), Ok(None));
        assert!(
            cfg(serde_json::json!({"average": 1, "sourceCriterion": {"ipStrategy": {"depth": 0}}}))
                .is_ok()
        );
        for bad in [
            serde_json::json!({"average": 1, "period": "500ms"}),
            serde_json::json!({"average": 1, "period": "2h"}),
            serde_json::json!({"average": 1, "sourceCriterion": {"requestHeaderName": "X-Key"}}),
            serde_json::json!({"average": 1, "sourceCriterion": {"ipStrategy": {"depth": 1}}}),
            serde_json::json!({"average": -1}),
        ] {
            assert!(cfg(bad.clone()).is_err(), "{bad}");
        }
        let doc = serde_json::json!({"http": {
            "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": ["limit"]},
                        "h": {"rule": "Host(`b.test`)", "service": "s", "middlewares": ["by-header"]}},
            "middlewares": {"limit": {"rateLimit": {"average": 5, "burst": 10}},
                            "by-header": {"rateLimit": {"average": 5, "sourceCriterion": {"requestHost": true}}}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
        let imp = read(&doc.to_string()).expect("read");
        let site = |h: &str| {
            imp.sites
                .iter()
                .find(|s| s.hosts == [h])
                .expect(h)
                .locations[0]
                .clone()
        };
        assert_eq!(
            site("a.test").mw.rate_limit.map(|r| (r.average, r.burst)),
            Some((5, 10))
        );
        assert_eq!(site("b.test").action, Action::Respond(403));
    }

    #[test]
    fn www_to_apex_redirects_are_converted_and_other_expressions_fail_closed() {
        let w = |regex: &str, replacement: &str| {
            www_redirect(&serde_json::json!({"regex": regex, "replacement": replacement}))
        };
        let to = WwwRedirect::To {
            from: "www.a.test".into(),
            origin: "https://a.test".into(),
        };
        assert_eq!(
            w(r"^https?://www\.a\.test/(.*)", "https://a.test/${1}"),
            Some(to.clone())
        );
        assert_eq!(
            w(r"^https?://www\.a\.test/(.*)$", "https://a.test/$1"),
            Some(to)
        );
        assert_eq!(
            w(r"^https?://www\.(.+)", "https://${1}"),
            Some(WwwRedirect::StripWww)
        );
        for (regex, replacement) in [
            // Another host, a lost path, plain HTTP, a host from the request.
            (r"^https?://www\.a\.test/(.*)", "https://evil.test/${1}"),
            (r"^https?://www\.a\.test/(.*)", "https://a.test/"),
            (r"^https?://www\.a\.test/(.*)", "http://a.test/${1}"),
            (r"^https?://([^/]+)/(.*)", "https://${1}/${2}"),
            (
                r"^https?://www\.a\.test/old/(.*)",
                "https://a.test/new/${1}",
            ),
            (r"^http://www\.a\.test/(.*)", "https://a.test/${1}"),
            (r"^https?://www\.(.*)", "https://${1}.evil.test"),
        ] {
            assert_eq!(w(regex, replacement), None, "{regex} -> {replacement}");
        }
        assert_eq!(
            WwwRedirect::StripWww.target("www.b.test").as_deref(),
            Some("https://b.test")
        );
        assert_eq!(WwwRedirect::StripWww.target("b.test"), None);

        let doc = serde_json::json!({"http": {
            "routers": {
                "www": {"rule": "Host(`www.a.test`) || Host(`a.test`)", "service": "s", "middlewares": ["apex"], "tls": {}},
                "odd": {"rule": "Host(`c.test`)", "service": "s", "middlewares": ["odd"]},
                "strip": {"rule": "Host(`d.test`) && PathPrefix(`/admin`)", "service": "s", "middlewares": ["other"]}},
            "middlewares": {
                "apex": {"redirectRegex": {"regex": r"^https?://www\.(.*)", "replacement": "https://${1}", "permanent": true}},
                "odd": {"redirectRegex": {"regex": "^https?://c\\.test/(.*)", "replacement": "https://x.test/${1}"}},
                "other": {"stripPrefix": {"prefixes": ["/api"]}}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
        let imp = read(&doc.to_string()).expect("read");
        let site = |h: &str| {
            imp.sites
                .iter()
                .find(|s| s.hosts == [h])
                .expect(h)
                .locations[0]
                .clone()
        };
        assert_eq!(
            site("www.a.test").action,
            Action::Redirect {
                to: "https://a.test".into(),
                status: 301
            }
        );
        // The expression does not match the apex, which Traefik would serve.
        assert_eq!(site("a.test").action, Action::Respond(403));
        assert_eq!(site("c.test").action, Action::Respond(403));
        // A stripPrefix that misses the rule's prefix closes the path
        // rather than leaving it to a broader router.
        assert_eq!(site("d.test").action, Action::Respond(403));
    }

    #[test]
    fn the_file_providers_tls_section_is_reported() {
        let doc = serde_json::json!({
            "http": {"routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "tls": {}}},
                     "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}},
            "tls": {"certificates": [{"certFile": "/tls/a.crt", "keyFile": "/tls/a.key"}]}
        });
        let imp = read(&doc.to_string()).expect("read");
        assert!(
            imp.skipped.iter().any(|s| s.at == "tls" && !s.harmless),
            "{:?}",
            imp.skipped
        );
        assert!(imp.sites[0].tls);
    }

    #[test]
    fn default_tls_options_that_cannot_be_seen_are_reported() {
        for (tls, options, told) in [
            (serde_json::json!({}), serde_json::json!({}), true),
            (
                serde_json::json!({"options": "default"}),
                serde_json::json!({}),
                true,
            ),
            (
                serde_json::json!({}),
                serde_json::json!({"default": {"minVersion": "VersionTLS12"}}),
                false,
            ),
            (serde_json::Value::Null, serde_json::json!({}), false),
        ] {
            let doc = serde_json::json!({
                "http": {
                    "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "tls": tls, "entryPoints": ["web"]}},
                    "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}
                },
                "tls": {"options": options}
            });
            let imp = read(&doc.to_string()).expect("read");
            let skipped = format!("{:?}", imp.skipped);
            assert_eq!(skipped.contains("default TLS options"), told, "{doc}");
        }
    }

    #[test]
    fn a_protected_prefix_keeps_the_names_it_begins() {
        const HASH: &str = "$2a$14$CjXFunwXN/SspD8f9./7Wu4ZkZtJiXC.dCZUr9gWCmwIikkYh0iYq";
        let ask = |rule: &str, mw: &str, path: &str| {
            let doc = serde_json::json!({"http": {
                "routers": {
                    "all": {"rule": "Host(`a.test`)", "service": "s"},
                    "own": {"rule": format!("Host(`a.test`) && {rule}"), "service": "s", "middlewares": [mw]}},
                "middlewares": {
                    "in": {"basicAuth": {"users": [format!("u:{HASH}")]}},
                    "sso": {"plugin": {"x": {}}},
                    "gone": {"stripPrefix": {"prefixes": ["/admin"]}},
                    "both": {"chain": {"middlewares": ["in", "gone"]}}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
            let source = super::super::Source::Traefik;
            super::super::answer(source, &doc.to_string(), "a.test", path)
        };
        for (rule, mw, path, want) in [
            ("PathPrefix(`/admin`)", "in", "/admin/x", "ask"),
            ("PathPrefix(`/admin`)", "in", "/administrator", "ask"),
            ("PathPrefix(`/admin`)", "in", "/admin.php", "ask"),
            ("PathPrefix(`/admin`)", "in", "/x/admin", "open"),
            ("PathPrefix(`/admin`)", "in", "/ADMIN", "open"),
            ("PathPrefix(`/admin`)", "sso", "/administrator", "403"),
            ("PathPrefix(`/admin`)", "both", "/admin/x", "ask"),
            ("PathPrefix(`/admin`)", "both", "/administrator", "403"),
            ("PathPrefix(`/admin/`)", "in", "/admin/x", "ask"),
            ("PathPrefix(`/admin/`)", "in", "/administrator", "open"),
            ("Path(`/admin`)", "in", "/administrator", "open"),
        ] {
            assert_eq!(ask(rule, mw, path), want, "{rule} {mw} {path}");
        }
    }

    #[test]
    fn an_allow_list_for_an_address_in_a_header_is_closed() {
        for (strategy, closed) in [
            (serde_json::json!(null), false),
            (serde_json::json!({}), false),
            (serde_json::json!({"depth": 0}), false),
            (serde_json::json!({"depth": 1}), true),
            (serde_json::json!({"excludedIPs": ["10.0.0.1"]}), true),
        ] {
            let mut list = serde_json::json!({"sourceRange": ["10.0.0.0/8"]});
            if !strategy.is_null() {
                list["ipStrategy"] = strategy;
            }
            let doc = serde_json::json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": ["list"]}},
                "middlewares": {"list": {"ipAllowList": list}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
            let imp = read(&doc.to_string()).expect("read");
            let got = &imp.sites[0].locations[0].action;
            assert_eq!(*got == Action::Respond(403), closed, "{doc}");
        }
    }

    #[test]
    fn two_sign_ins_on_one_router_are_closed_and_the_plan_is_valid() {
        let hash = "$2a$04$abcdefghijklmnopqrstuuK3p1Yx0rYb7y3m1q1o0s8o8m4d8m6e2";
        let user = |n: &str| serde_json::json!({"basicAuth": {"users": [format!("{n}:{hash}")]}});
        let ask = serde_json::json!({"forwardAuth": {"address": "http://127.0.0.1:9001/v"}});
        for (names, closed) in [
            (vec!["a", "b"], true),
            (vec!["a", "a"], false),
            (vec!["a", "same"], false),
            (vec!["a", "ask"], true),
            (vec!["ask", "a"], true),
            (vec!["ask"], false),
        ] {
            let doc = serde_json::json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": names}},
                "middlewares": {"a": user("a"), "same": user("a"), "b": user("b"), "ask": ask},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}}});
            let imp = read(&doc.to_string()).expect("read");
            let l = &imp.sites[0].locations[0];
            assert_eq!(l.action == Action::Respond(403), closed, "{names:?} {l:?}");
            assert!(
                l.mw.basic_auth.is_empty() || l.mw.forward_auth.is_none(),
                "{names:?}"
            );
        }
    }

    #[test]
    fn a_router_that_wants_client_certificates_is_closed() {
        for (options, router, closed) in [
            (
                serde_json::json!({"m": {"clientAuth": {"caFiles": ["/ca"], "clientAuthType": "RequireAndVerifyClientCert"}}}),
                serde_json::json!({"options": "m@file"}),
                true,
            ),
            (
                serde_json::json!({"default": {"clientAuth": {"clientAuthType": "RequireAnyClientCert"}}}),
                serde_json::json!({}),
                true,
            ),
            (
                serde_json::json!({"m": {"minVersion": "VersionTLS13"}}),
                serde_json::json!({"options": "m"}),
                false,
            ),
            (
                serde_json::json!({"m": {"clientAuth": {"clientAuthType": "NoClientCert"}}}),
                serde_json::json!({"options": "m"}),
                false,
            ),
            (
                serde_json::json!({}),
                serde_json::json!({"options": "elsewhere"}),
                true,
            ),
            (serde_json::json!({}), serde_json::json!({}), false),
        ] {
            let doc = serde_json::json!({
                "http": {"routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "tls": router}},
                         "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}}},
                "tls": {"options": options}
            });
            let imp = read(&doc.to_string()).expect("read");
            let l = &imp.sites[0].locations[0];
            assert_eq!(l.action == Action::Respond(403), closed, "{doc}");
        }
    }

    #[test]
    fn https_servers_are_reached_over_tls_with_what_their_transport_says() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let read_one = |lb: Value, transports: Value| {
            read(
                &serde_json::json!({"http": {
                    "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "tls": {}}},
                    "services": {"s": {"loadBalancer": lb}}, "serversTransports": transports}})
                .to_string(),
            )
            .expect("read")
        };
        let servers =
            serde_json::json!([{"url": "https://10.0.0.1:8443"}, {"url": "https://app.internal/"}]);
        let imp = read_one(
            serde_json::json!({"servers": servers, "serversTransport": "own"}),
            serde_json::json!({"own": {"serverName": "app.internal", "rootCAs": [pem]}}),
        );
        let g = &imp.groups[0];
        assert_eq!(
            g.targets,
            [
                ("https://10.0.0.1:8443".to_owned(), 1),
                ("https://app.internal".to_owned(), 1)
            ]
        );
        let tls = g.tls.clone().expect("tls");
        assert_eq!(tls.server_name.as_deref(), Some("app.internal"));
        assert_eq!(tls.ca.as_deref(), Some(pem));

        // Two providers may each have a service of one name: each router
        // keeps its own.
        let imp = read(
            &serde_json::json!({"http": {
                "routers": {
                    "one@docker": {"rule": "Host(`one.test`)", "service": "app"},
                    "two@file": {"rule": "Host(`two.test`)", "service": "app"},
                    "three@file": {"rule": "Host(`three.test`)", "service": "app@file"}},
                "services": {
                    "app@docker": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1"}]}},
                    "app@file": {"loadBalancer": {"servers": [{"url": "https://10.0.0.2:8443"}]}}}}})
            .to_string(),
        )
        .expect("read");
        for (host, target) in [
            ("one.test", "10.0.0.1:80"),
            ("two.test", "https://10.0.0.2:8443"),
            ("three.test", "https://10.0.0.2:8443"),
        ] {
            let site = imp.sites.iter().find(|s| s.hosts == [host]).expect(host);
            let Action::Proxy { group, .. } = &site.locations[0].action else {
                panic!("{host} is not proxied");
            };
            let g = imp.groups.iter().find(|g| &g.name == group).expect("group");
            assert_eq!(g.targets[0].0, target, "{host}");
        }
        assert_eq!(imp.groups.len(), 2);

        // So has a service's serversTransport, and a name its own provider
        // does not have is not found: another's is a different thing.
        let imp = read(
            &serde_json::json!({"http": {
                "routers": {
                    "two@file": {"rule": "Host(`two.test`)", "service": "app"},
                    "lost@docker": {"rule": "Host(`lost.test`)", "service": "app"}},
                "services": {
                    "app@file": {"loadBalancer": {"servers": [{"url": "https://10.0.0.2:8443"}],
                        "serversTransport": "own"}}},
                "serversTransports": {
                    "own@docker": {"serverName": "docker.internal"},
                    "own@file": {"serverName": "file.internal"}}}})
            .to_string(),
        )
        .expect("read");
        assert_eq!(imp.groups.len(), 1);
        let tls = imp.groups[0].tls.clone().expect("tls");
        assert_eq!(tls.server_name.as_deref(), Some("file.internal"));
        let lost = imp.sites.iter().find(|s| s.hosts == ["lost.test"]);
        assert!(
            lost.is_none_or(|s| !matches!(s.locations[0].action, Action::Proxy { .. })),
            "{lost:?}"
        );

        // The check cannot be turned off, a file is not read, and servers
        // without TLS do not stay beside those with it: all reported.
        let imp = read_one(
            serde_json::json!({"servers": [{"url": "https://10.0.0.1"}, {"url": "http://10.0.0.2"}],
                "serversTransport": "odd@file"}),
            serde_json::json!({"odd@file": {"insecureSkipVerify": true, "rootCAs": ["/ca.pem"],
                "certificates": [{"certFile": "/c.pem", "keyFile": "/k.pem"}]}}),
        );
        assert_eq!(imp.groups[0].targets, [("https://10.0.0.1".to_owned(), 1)]);
        assert_eq!(imp.groups[0].tls, None);
        for what in [
            "serversTransport.insecureSkipVerify",
            "serversTransport.rootCAs",
            "serversTransport.certificates",
            "http://10.0.0.2",
        ] {
            assert!(imp.skipped.iter().any(|s| s.what == what), "{what}");
        }
    }

    #[test]
    fn a_sticky_service_stays_sticky() {
        for (cookie, want) in [
            (serde_json::json!({}), serde_json::json!({})),
            (
                serde_json::json!({"name": "lvl1", "secure": true, "maxAge": 60}),
                serde_json::json!({"cookie": "lvl1", "max_age_seconds": 60}),
            ),
            (
                serde_json::json!({"name": "a b", "maxAge": -1}),
                serde_json::json!({}),
            ),
        ] {
            let doc = serde_json::json!({"http": {
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "s"}},
                "services": {"s": {"loadBalancer": {"sticky": {"cookie": cookie}, "servers": [{"url": "http://127.0.0.1:9000"}]}}}
            }});
            let imp = read(&doc.to_string()).expect("read");
            assert_eq!(serde_json::json!(imp.groups[0].sticky), want);
        }
    }

    #[test]
    fn chains_that_fan_out_are_refused_quickly() {
        let names = vec!["c"; 100];
        let doc = serde_json::json!({"http": {
            "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": ["c"]}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}},
            "middlewares": {"c": {"chain": {"middlewares": names}}}
        }});
        let t = super::super::worked();
        let r = super::super::plan(
            &serde_json::json!({}),
            &super::super::Request {
                source: super::super::Source::Traefik,
                text: doc.to_string(),
                tenant: None,
                acme: None,
            },
        );
        let e = r.err().unwrap_or_default();
        assert!(e.contains("conversion steps"), "{e}");
        assert!(
            (super::super::worked() - t) < std::time::Duration::from_secs(5),
            "{:?}",
            (super::super::worked() - t)
        );
    }

    fn action_of(doc: serde_json::Value) -> Action {
        let imp = read(&doc.to_string()).expect("read");
        imp.sites[0].locations[0].action.clone()
    }

    fn router_with(mw: serde_json::Value, entry: &[&str]) -> serde_json::Value {
        serde_json::json!({"http": {
            "routers": {"r": {"rule": "Host(`a.test`)", "service": "s", "middlewares": ["m", "n"], "entryPoints": entry}},
            "services": {"s": {"loadBalancer": {"servers": [{"url": "http://127.0.0.1:9000"}]}}},
            "middlewares": mw
        }})
    }

    #[test]
    fn protection_that_cannot_be_read_fails_closed() {
        let ok = serde_json::json!({"compress": {}});
        for (m, why) in [
            (
                serde_json::json!({"basicAuth": {"users": ["ops"]}}),
                "user without a hash",
            ),
            (serde_json::json!({"basicAuth": {"users": []}}), "no users"),
            (
                serde_json::json!({"ipAllowList": {"sourceRange": []}}),
                "empty allow list",
            ),
        ] {
            let doc = router_with(serde_json::json!({"m": m, "n": ok}), &["web"]);
            assert_eq!(action_of(doc), Action::Respond(403), "{why}");
        }
        // Two different allow lists: a union would widen access.
        let doc = router_with(
            serde_json::json!({"m": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}},
                               "n": {"ipAllowList": {"sourceRange": ["192.168.0.0/16"]}}}),
            &["web"],
        );
        assert_eq!(action_of(doc), Action::Respond(403));
        // The same list twice is kept.
        let doc = router_with(
            serde_json::json!({"m": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}},
                               "n": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}}),
            &["web"],
        );
        assert!(matches!(action_of(doc), Action::Proxy { .. }));
        // An entry point that may be private.
        let doc = router_with(
            serde_json::json!({"m": ok.clone(), "n": ok}),
            &["web", "internal"],
        );
        assert_eq!(action_of(doc), Action::Respond(403));
    }

    /// A router that says more than is known here, or that cannot be
    /// converted, leaves nothing open that it had closed.
    #[test]
    fn what_a_router_says_beside_the_known_closes_it() {
        let two = |more: Value| {
            let mut one = serde_json::json!({"rule": "Host(`a.test`) && PathPrefix(`/in`)",
                                             "service": "s", "entryPoints": ["web"]});
            for (k, v) in more.as_object().expect("settings") {
                one[k] = v.clone();
            }
            let doc = serde_json::json!({"http": {
                "routers": {"one": one, "all": {"rule": "Host(`a.test`)", "service": "s",
                                                "entryPoints": ["web"]}},
                "middlewares": {"office": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}}},
                "services": {"s": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}}}});
            let imp = read(&doc.to_string()).expect("reads");
            let mut out: Vec<(String, bool)> = (imp.sites.iter())
                .flat_map(|s| &s.locations)
                .map(|l| (l.prefix.clone(), l.action == Action::Respond(403)))
                .collect();
            out.sort();
            out
        };
        let (all, one) = ("/".to_owned(), "/in".to_owned());
        assert_eq!(
            two(serde_json::json!({"observability": {"tracing": false}, "provider": "file"})),
            [(all.clone(), false), (one.clone(), false)]
        );
        for more in [
            serde_json::json!({"parentRefs": ["login"]}),
            serde_json::json!({"ParentRefs": ["login"]}),
            serde_json::json!({"gate": {"by": "key"}}),
            serde_json::json!({"tls": {"certResolver": "le", "clients": "ours"}}),
        ] {
            assert_eq!(
                two(more.clone()),
                [(all.clone(), false), (one.clone(), true)],
                "{more}"
            );
        }
        // Without a service there is no place to close: the host is.
        for more in [
            serde_json::json!({"service": null, "middlewares": ["office"]}),
            serde_json::json!({"service": null, "parentRefs": ["login"]}),
        ] {
            assert_eq!(two(more.clone()), [(all.clone(), true)], "{more}");
        }
        assert_eq!(two(serde_json::json!({"service": null})), [(all, false)]);
    }

    /// Every setting read here has the spelling it is looked for with in
    /// `SETTINGS`, or one in another letter case would be passed over.
    #[test]
    fn all_settings_that_are_read_are_known() {
        let streams = include_str!("streams.rs");
        let (_, streams) = streams
            .split_once("// ---- Traefik ----")
            .expect("its part");
        let mut found = 0;
        for text in [include_str!("traefik.rs"), streams] {
            let (code, _) = text.split_once("#[cfg(test)]").expect("tests");
            // Those looked for, and all others with a capital inside.
            let looked = ["[", "get(", "get_mut(", "obj("];
            let parts: Vec<&str> = code.split('"').collect();
            for w in parts.windows(2) {
                let (before, k) = (w[0], w[1]);
                let word = !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric());
                let camel = k.starts_with(|c: char| c.is_ascii_lowercase())
                    && k.contains(|c: char| c.is_ascii_uppercase());
                if !word || !(camel || looked.iter().any(|l| before.ends_with(l))) {
                    continue;
                }
                // A name, what several begin with, and what only
                // /api/rawdata has, in this spelling.
                if matches!(k, "default" | "accessControl" | "usedBy") {
                    continue;
                }
                found += 1;
                assert!(SETTINGS.contains(&k), "{k} is not among SETTINGS");
            }
        }
        assert!(found > SETTINGS.len(), "{found}");
        // No two are one.
        let one: BTreeSet<String> = SETTINGS.iter().map(|k| folded(k)).collect();
        assert_eq!(one.len(), SETTINGS.len());
    }

    /// The guard is kept, its service becomes an upstream, and a route
    /// whose service cannot be reached stays closed.
    #[test]
    fn a_forward_auth_middleware_keeps_guarding_its_routes() {
        let plan = |address: &str| {
            let dynamic = serde_json::json!({"http": {
                "routers": {"app": {"rule": "Host(`app.test`)", "service": "app",
                                    "entryPoints": ["web"], "middlewares": ["early", "sso"]}},
                "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:8080"}]}}},
                // What the sign-in service writes is not written before it.
                "middlewares": {"early": {"headers": {"customRequestHeaders":
                                    {"remote-user": "x", "+Remote-User": "y"}}},
                                "sso": {"forwardAuth": {"address": address,
                    "trustForwardHeader": true, "authResponseHeaders": ["Remote-User"]}}}
            }});
            let doc = serde_json::json!({"version": 1,
                "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
                "upstreams": [], "routes": []});
            let imp = read(&dynamic.to_string()).expect("read");
            super::super::build(&doc, imp, Some("t")).expect("plan")
        };
        let p = plan("https://sso.internal/verify");
        assert_eq!(
            p.document["upstreams"][1]["targets"][0]["address"], "https://sso.internal",
            "{}",
            p.document
        );
        let p = plan("http://authelia:9091/api/authz/forward-auth");
        let r = &p.document["routes"][0];
        assert_eq!(
            r["middlewares"]["forward_auth"],
            serde_json::json!({"upstream": "import-forwardauth-sso", "path": "/api/authz/forward-auth",
                               "response_headers": ["Remote-User"]})
        );
        assert!(r["middlewares"].get("request_headers").is_none(), "{r}");
        let config: ployrix_gateway_config::GatewayConfig =
            serde_json::from_value(p.document.clone()).expect("parses");
        config.validate().expect("valid");
        assert_eq!(
            p.document["upstreams"].as_array().map(Vec::len),
            Some(2),
            "{}",
            p.document
        );
        for closed in [
            "ftp://authelia:9091/x",
            "http://a b/x",
            "http:///x",
            "https:///x",
            "",
        ] {
            let p = plan(closed);
            assert_eq!(
                p.document["routes"][0]["action"],
                serde_json::json!({"type": "respond", "status": 403}),
                "{closed}"
            );
        }
    }

    fn plan(http: Value) -> (Value, String) {
        let doc = serde_json::json!({"version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                          {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}],
            "acme": {"directory_url": "https://ca.test/dir", "agree_to_terms": true, "contact": ["mailto:a@a.test"], "storage_dir": "/var/lib/x"}, "upstreams": [], "routes": []});
        let imp = read(&serde_json::json!({"http": http}).to_string()).expect("read");
        let report = format!("{:?}", imp.skipped);
        let p = super::super::build(&doc, imp, Some("t")).expect("plan");
        (p.document, report)
    }

    /// The gateway asks the sign-in service with the visitor's own headers.
    #[test]
    fn header_rules_before_a_sign_in_are_not_passed_over() {
        let of = |before: Value| {
            plan(serde_json::json!({
                "routers": {"r": {"rule": "Host(`a.test`)", "service": "app", "entryPoints": ["web"],
                                  "middlewares": ["h", "sso"]}},
                "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
                "middlewares": {
                    "h": {"headers": {"customRequestHeaders": before}},
                    "sso": {"forwardAuth": {"address": "http://10.0.0.2:80/a",
                                            "authResponseHeaders": ["Remote-User"]}}}}))
        };
        for (before, action) in [
            // The sign-in service's own answer replaces it either way.
            (serde_json::json!({"Remote-User": ""}), "forward"),
            (serde_json::json!({"X-Api": "1"}), "respond"),
            (serde_json::json!({"X-Skip-Auth": ""}), "respond"),
        ] {
            let (d, report) = of(before);
            assert_eq!(d["routes"][0]["action"]["type"], action, "{d}");
            let notes = report.matches("sign-in service sees what they write");
            assert_eq!(notes.count(), usize::from(action == "respond"), "{report}");
        }
    }

    /// A redirect to HTTPS leaves those alone who came by it, so one router
    /// may be for both.
    #[test]
    fn a_redirect_to_https_does_nothing_by_https() {
        let of = |router: Value, scheme: &str| {
            let doc = serde_json::json!({"http": {"routers": {"r": router},
                "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
                "middlewares": {
                    "https": {"redirectScheme": {"scheme": "https"}},
                    "by-text": {"redirectRegex": {"regex": "^http://(.*)", "replacement": "https://${1}"}},
                    "auth": {"basicAuth": {"users": [format!("u:$2y$05${}", "a".repeat(53))]}}}}});
            let source = super::super::Source::Traefik;
            let routes = super::super::planned_for(scheme, source, &doc.to_string());
            super::super::answer_to(&routes, "s.test", "/x", &[])
        };
        for mw in ["https", "by-text"] {
            let mut router = serde_json::json!({"rule": "Host(`s.test`)", "service": "app",
                "entryPoints": ["web"], "middlewares": [mw]});
            assert_eq!(of(router.clone(), "http"), "away", "{mw}");
            for entry in [&["websecure"][..], &["web", "websecure"]] {
                router["entryPoints"] = entry.into();
                for tls in [Value::Null, serde_json::json!({})] {
                    router["tls"] = tls;
                    let got = ["http", "https"].map(|scheme| of(router.clone(), scheme));
                    assert_eq!(got, ["away", "open"], "{router}");
                    // What else it asks for counts there.
                    let mut asks = router.clone();
                    asks["middlewares"] = serde_json::json!([mw, "auth"]);
                    assert_eq!(of(asks.clone(), "https"), "ask", "{asks}");
                }
            }
        }
    }

    /// Traefik asks the router with the longest rule first. What one of them
    /// sends to HTTPS must not be open by plain HTTP because its own rule is
    /// not converted, or is for every host.
    #[test]
    fn what_a_router_sends_to_https_is_not_served_by_plain_http() {
        let app = |rule: &str, entry: &str| serde_json::json!({"rule": rule, "service": "app", "entryPoints": [entry]});
        // What `a` and `r` do on `web`, beside what `a` serves by HTTPS too.
        let of = |rule: &str, change: Value, by_https: bool| {
            let mut routers =
                serde_json::json!({"a": app("Host(`s.test`)", "web"), "r": app(rule, "web")});
            routers["r"]["middlewares"] = serde_json::json!(["https"]);
            for (k, v) in change.as_object().into_iter().flatten() {
                routers["r"][k] = v.clone();
            }
            if by_https {
                routers["secure"] = app("Host(`s.test`)", "websecure");
            }
            let doc = serde_json::json!({"http": {"routers": routers,
                "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
                "middlewares": {
                    "https": {"redirectScheme": {"scheme": "https", "permanent": true}},
                    "chain": {"chain": {"middlewares": ["https"]}},
                    "by-text": {"redirectRegex": {"regex": "^http://(.*)", "replacement": "https://${1}"}},
                    "other": {"redirectRegex": {"regex": "^http://(.*)", "replacement": "http://x.test/${1}"}},
                    "www": {"redirectRegex": {"regex": r"^https?://www\.(.*)", "replacement": "https://${1}"}},
                    "few": {"ipAllowList": {"sourceRange": ["10.0.0.0/8"]}},
                    "plain": {"compress": {}}}}})
            .to_string();
            let by = |scheme: &str, path: &str| {
                let routes = super::super::planned_for(scheme, super::super::Source::Traefik, &doc);
                super::super::answer_to(&routes, "s.test", path, &[])
            };
            let all = read(&doc).expect("read").skipped;
            let said = |text: &str| {
                let of = |s: &&super::super::Skip| s.at == "router r" && s.reason.contains(text);
                all.iter().filter(of).any(|s| s.what == "s.test")
            };
            let named = [
                said("all of them are sent there"),
                said("served by plain HTTP"),
            ];
            // Traefik comes to the app for the others.
            let first =
                |s: &super::super::Skip| s.reason.contains("comes first for these requests");
            assert!(!(named[0] && all.iter().any(first)), "{all:?}");
            (
                [by("http", "/x"), by("http", "/shop/x"), by("https", "/x")],
                named,
            )
        };
        let none = Value::Null;
        let first = serde_json::json!({"priority": 100});
        let with = |mw: &str| serde_json::json!({"middlewares": [mw]});
        let header = "Host(`s.test`) && Header(`X-Forwarded-Proto`, `http`)";
        for (rule, change) in [
            (header, &none),
            (header, &with("chain")),
            (header, &with("by-text")),
            (
                header,
                &serde_json::json!({"middlewares": ["www", "https"]}),
            ),
            (
                "Host(`s.test`) && HeaderRegexp(`X-Forwarded-Proto`, `^http$`)",
                &none,
            ),
            (
                "Host(`s.test`) && !Header(`X-Forwarded-Proto`, `https`)",
                &none,
            ),
            ("Host(`s.test`) && Query(`secure`, `1`)", &none),
            ("HostRegexp(`^[a-z.]+$`)", &none),
        ] {
            let (got, named) = of(rule, change.clone(), true);
            assert_eq!(got, ["away", "away", "open"], "{rule} {change}");
            assert_eq!(named, [true, false], "{rule} {change}");
            // Nobody here speaks HTTPS for the name: a proxy in front may,
            // and a redirect would lead back to it without end.
            let (got, named) = of(rule, change.clone(), false);
            assert_eq!(got, ["open", "open", "none"], "{rule} {change}");
            assert_eq!(named, [false, true], "{rule} {change}");
        }
        // It has the name for HTTPS itself.
        let both = serde_json::json!({"entryPoints": ["websecure", "web"]});
        let (got, named) = of(header, both, false);
        assert_eq!(got, ["away", "away", "none"]);
        assert_eq!(named, [true, false]);
        // It is known which requests these take.
        for by_https in [true, false] {
            let https = if by_https { "open" } else { "none" };
            let (got, named) = of("PathPrefix(`/`)", first.clone(), by_https);
            assert_eq!(
                (got, named),
                (["away", "away", https].map(Into::into), [false; 2])
            );
            let (got, named) = of("PathPrefix(`/shop`)", first.clone(), by_https);
            assert_eq!(
                (got, named),
                (["open", "away", https].map(Into::into), [false; 2])
            );
        }
        // One router for both, before the one on `web` alone.
        let both = serde_json::json!({"entryPoints": ["web", "websecure"], "priority": 100});
        let (got, named) = of("Host(`s.test`)", both.clone(), false);
        assert_eq!(
            (got, named),
            (["away", "away", "open"].map(Into::into), [false; 2])
        );
        let (got, _) = of("Host(`s.test`) && PathPrefix(`/shop`)", both, true);
        assert_eq!(got, ["open", "away", "open"]);
        // It comes later, leads elsewhere, or is not on `web`.
        for (rule, change) in [
            (header, serde_json::json!({"priority": 1})),
            ("PathPrefix(`/`)", serde_json::json!({"priority": 1})),
            (header, with("other")),
            (header, with("plain")),
            (header, serde_json::json!({"entryPoints": ["websecure"]})),
            (
                "PathPrefix(`/`)",
                serde_json::json!({"entryPoints": ["websecure"], "priority": 100}),
            ),
        ] {
            let (got, named) = of(rule, change.clone(), true);
            assert_eq!(got, ["open"; 3], "{rule} {change}");
            assert_eq!(named, [false; 2], "{rule} {change}");
        }
        // One that lets in only some closes the host, as before.
        let (got, named) = of(
            header,
            serde_json::json!({"middlewares": ["few", "https"]}),
            true,
        );
        assert_eq!((got, named), (["403"; 3].map(Into::into), [false; 2]));
    }

    /// A redirect for every host takes what comes after it, and leaves what
    /// comes before.
    #[test]
    fn a_redirect_for_every_host_keeps_traefiks_order() {
        let app = |rule: &str, priority: u32| serde_json::json!({"rule": rule, "service": "app", "entryPoints": ["web"], "priority": priority});
        for rule in ["PathPrefix(`/`)", "HostRegexp(`.+`)"] {
            let mut all = app(rule, 100);
            all["middlewares"] = serde_json::json!(["https"]);
            let doc = serde_json::json!({"http": {"routers": {
                    "before": app("Host(`a.test`) && PathPrefix(`/open`)", 1000),
                    "whole": app("Host(`b.test`)", 1000),
                    "all": all,
                    "a": app("Host(`a.test`) || Host(`c.test`)", 10),
                    "b": app("Host(`b.test`) && PathPrefix(`/x`)", 10),
                    "tls": {"rule": "Host(`a.test`) || Host(`b.test`) || Host(`c.test`)",
                        "service": "app", "entryPoints": ["websecure"]}},
                "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
                "middlewares": {"https": {"redirectScheme": {"scheme": "https"}}}}})
            .to_string();
            let source = super::super::Source::Traefik;
            let routes = super::super::planned_for("http", source, &doc);
            for (host, path, want) in [
                ("a.test", "/open/x", "open"),
                ("a.test", "/x", "away"),
                ("b.test", "/x", "open"),
                ("c.test", "/open/x", "away"),
            ] {
                let got = super::super::answer_to(&routes, host, path, &[]);
                assert_eq!(got, want, "{rule} {host}{path}");
            }
        }
    }

    #[test]
    fn hosts_with_a_path_expression_keep_traefiks_order() {
        let services = serde_json::json!({"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}});
        let router = |rule: &str, priority: i64| serde_json::json!({"rule": rule, "service": "app", "entryPoints": ["web"], "priority": priority});
        let (d, _) = plan(serde_json::json!({"services": services, "routers": {
            "all": router("Host(`a.test`) || Host(`b.test`)", 1),
            "api": router("Host(`a.test`) && PathPrefix(`/api`)", 50),
            "rx": router("Host(`a.test`) && PathRegexp(`/v[0-9]+$`)", 20),
            "low": router("Host(`a.test`) && PathPrefix(`/other/long/path`)", 10),
        }}));
        let mut all: Vec<_> = d["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .map(|r| {
                (
                    -r["priority"].as_i64().unwrap_or(0),
                    r["hosts"][0].as_str().unwrap_or_default(),
                    r["path_regex"]
                        .as_str()
                        .or(r["path_prefix"].as_str())
                        .unwrap_or("/"),
                )
            })
            .collect();
        all.sort_unstable();
        assert_eq!(
            all,
            [
                (-4, "a.test", "/api"),
                (-3, "a.test", "/v[0-9]+$"),
                (-2, "a.test", "/other/long/path"),
                (-1, "a.test", "/"),
                (0, "b.test", "/"),
            ],
            "{d}"
        );
    }

    /// Every way a guarded path could end up behind another, open router.
    #[test]
    fn middlewares_that_change_the_path_are_converted_or_close_the_route() {
        let services = serde_json::json!({"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}});
        let run = |rule: &str, changes: &[Value]| {
            let named: serde_json::Map<String, Value> = (changes.iter().enumerate())
                .map(|(i, m)| (format!("m{i}"), m.clone()))
                .collect();
            let names: Vec<&String> = named.keys().collect();
            let (d, report) = plan(
                serde_json::json!({"services": services, "middlewares": named,
                "routers": {"r": {"rule": rule, "service": "app", "entryPoints": ["web"], "middlewares": names}}}),
            );
            let of = |r: &Value| {
                (r["action"]["type"] == "forward").then(|| r["action"]["rewrite"].clone())
            };
            let open: Vec<Value> = (d["routes"].as_array().into_iter().flatten())
                .filter_map(of)
                .collect();
            (open, report)
        };
        let (site, api) = ("Host(`a.test`)", "Host(`a.test`) && PathPrefix(`/api`)");
        let add = |p: &str| serde_json::json!({"addPrefix": {"prefix": p}});
        let rx = |x: &str, w: &str| serde_json::json!({"replacePathRegex": {"regex": x, "replacement": w}});
        let prefix = |w: &str| serde_json::json!({"type": "replace_prefix", "with": w});
        let regex =
            |x: &str, w: &str| serde_json::json!({"type": "replace_regex", "regex": x, "with": w});
        for (rule, change, want) in [
            (site, add("/v1"), prefix("/v1")),
            (site, add("v1/"), prefix("/v1")),
            (api, add("/v1"), prefix("/v1/api")),
            (
                api,
                serde_json::json!({"replacePath": {"path": "/one"}}),
                serde_json::json!({"type": "replace", "path": "/one"}),
            ),
            (
                api,
                serde_json::json!({"stripPrefix": {"prefixes": ["/api"]}}),
                prefix("/"),
            ),
            (
                api,
                rx("^/api/(.*)", "/v2/$1"),
                regex("^/api/(.*)", "/v2/${1}"),
            ),
            (
                site,
                rx("^/(?P<who>[a-z]+)/x$", "/x/${who}$"),
                regex("^/(?P<who>[a-z]+)/x$", "/x/${who}$$"),
            ),
            (
                site,
                serde_json::json!({"stripPrefixRegex": {"regex": ["/[a-z]+/v[0-9]+"]}}),
                regex("^(?:/[a-z]+/v[0-9]+)", ""),
            ),
        ] {
            let (open, report) = run(rule, std::slice::from_ref(&change));
            assert_eq!(open, [want], "{change}: {report}");
        }
        for (rule, changes, why) in [
            // Go reads `$1x` as the part named `1x`, which there is not.
            (api, vec![rx("^/api/(.*)", "/$1x")], "names ${1x}"),
            (api, vec![rx("/api", "/v2")], "every place"),
            (api, vec![rx("^/api/(", "/v2")], "replacePathRegex"),
            (api, vec![rx("^/api", "/v2?a=1")], "with: must be"),
            (api, vec![add("/a?b")], "addPrefix"),
            (api, vec![add("/../b")], "addPrefix"),
            (
                api,
                vec![serde_json::json!({"replacePath": {}})],
                "replacePath",
            ),
            (
                api,
                vec![serde_json::json!({"stripPrefixRegex": {"regex": ["/a", "/b"]}})],
                "only one expression",
            ),
            (
                api,
                vec![serde_json::json!({"stripPrefix": {"prefixes": ["/other"]}})],
                "stripPrefix /other",
            ),
            (api, vec![add("/v1"), rx("^/v1/", "/")], "not combined"),
        ] {
            let (open, report) = run(rule, &changes);
            assert!(open.is_empty(), "{changes:?}: {open:?}");
            assert!(report.contains(why), "{changes:?}: {report}");
        }
    }

    #[test]
    fn replacements_mean_what_they_mean_in_go() {
        for (go, here) in [
            ("/a", "/a"),
            ("/$1/b", "/${1}/b"),
            ("/$1b", "/${1b}"),
            ("/${1}b", "/${1}b"),
            ("/$$1", "/$$1"),
            ("/a$", "/a$$"),
            ("/$-x$name", "/$$-x${name}"),
        ] {
            assert_eq!(template(go), here, "{go}");
        }
    }

    #[test]
    fn a_guard_is_never_lost_to_an_open_router() {
        let services = serde_json::json!({"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}},
            "tls": {"weighted": {"services": [{"name": "app", "weight": 1}]}}});
        let sso = serde_json::json!({
            "sso": {"forwardAuth": {"address": "http://10.0.0.2:80/a"}},
            "rx": {"forwardAuth": {"address": "http://10.0.0.2:80/a", "authResponseHeadersRegex": "^X-Auth-"}},
            "strip": {"stripPrefix": {"prefixes": ["/app"]}},
            "slow": {"rateLimit": {"average": 5, "burst": 5}},
            "gzip": {"compress": {}}});
        let router = |rule: &str, mw: &[&str], priority: i64| {
            serde_json::json!({"rule": rule, "service": "app",
                "entryPoints": ["web"], "middlewares": mw, "priority": priority})
        };
        let run = |routers: Value| {
            plan(serde_json::json!({"routers": routers, "services": services, "middlewares": sso}))
        };
        let open = |d: &Value| {
            d["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| {
                    r["action"]["type"] == "forward" && r["middlewares"]["forward_auth"].is_null()
                })
                .count()
        };
        let guarded = |d: &Value| {
            d["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["middlewares"]["forward_auth"].is_object())
                .count()
        };

        // A rule that cannot be converted, with and without readable hosts.
        for rule in [
            "Host(`a.test`) && PathRegexp(`^/(admin|b\\sc)`)",
            "Host(`a.test`) && !Path(`/x`)",
            "HostRegexp(`.*`) && PathPrefix(`/admin`)",
            "PathPrefix(`/admin`)",
        ] {
            let (d, report) = run(serde_json::json!({
                "site": router("Host(`a.test`)", &[], 0), "adm": router(rule, &["sso"], 0)}));
            assert_eq!(open(&d), 0, "{rule}: {d}");
            assert!(report.contains("the whole host answers 403"), "{report}");
        }
        // Another host stays open, and a router that guards nothing closes nothing.
        let (d, _) = run(serde_json::json!({
            "b": router("Host(`b.test`)", &[], 0),
            "adm": router("Host(`a.test`) && ClientIP(`10.0.0.0/8`)", &["sso"], 0)}));
        assert_eq!(open(&d), 1);
        let (d, _) = run(serde_json::json!({
            "a": router("Host(`a.test`)", &[], 0),
            "z": router("Host(`a.test`) && ClientIP(`10.0.0.0/8`)", &["gzip"], 0)}));
        assert_eq!(open(&d), 1);
        // An expression is converted, and stays before the broad router.
        let (d, _) = run(serde_json::json!({
            "site": router("Host(`a.test`)", &[], 0),
            "adm": router("Host(`a.test`) && PathRegexp(`^/admin`)", &["sso"], 0)}));
        assert_eq!((open(&d), guarded(&d)), (1, 1), "{d}");
        // The same rule twice, and a longer path below a higher priority.
        for rule in ["Host(`a.test`)", "Host(`a.test`) && PathPrefix(`/open`)"] {
            let (d, _) = run(serde_json::json!({
                "a-open": router(rule, &[], 0), "b-sso": router("Host(`a.test`)", &["sso"], 100)}));
            assert_eq!((open(&d), guarded(&d)), (0, 1), "{rule}: {d}");
        }
        // The usual order: the longer rule comes first, both are kept.
        let (d, _) = run(serde_json::json!({
            "pub": router("Host(`a.test`) && PathPrefix(`/open`)", &[], 0),
            "all": router("Host(`a.test`)", &["sso"], 0)}));
        assert_eq!((open(&d), guarded(&d)), (1, 1), "{d}");
        // Some methods only.
        let (d, _) = run(serde_json::json!({
            "pub": router("Host(`a.test`) && PathPrefix(`/x`)", &[], 1),
            "all": router("Host(`a.test`) && Method(`POST`)", &["sso"], 100)}));
        assert_eq!(open(&d), 0, "{d}");
        // On the same path the gateway picks the route with methods itself.
        let (d, _) = run(serde_json::json!({
            "pub": router("Host(`a.test`)", &[], 1),
            "all": router("Host(`a.test`) && Method(`POST`)", &["sso"], 100)}));
        assert_eq!((open(&d), guarded(&d)), (1, 1), "{d}");
        // Another protection is not the same protection.
        let (d, _) = run(serde_json::json!({
            "lim": router("Host(`a.test`) && PathPrefix(`/x`)", &["slow"], 1),
            "all": router("Host(`a.test`) && Method(`POST`)", &["sso"], 100)}));
        assert_eq!(open(&d), 0, "{d}");
        // Equal priorities.
        let (d, _) = run(serde_json::json!({
            "a-open": router("Host(`a.test`)", &[], 0),
            "b-sso": router("Host(`a.test`)", &["sso"], 0)}));
        assert_eq!((open(&d), guarded(&d)), (0, 1), "{d}");
        // A guard on both entry points, or on all of them.
        for entries in [serde_json::json!(["web", "websecure"]), Value::Null] {
            let mut adm = router("Host(`a.test`) && PathPrefix(`/admin`)", &["sso"], 0);
            adm["entryPoints"] = entries;
            let mut secure = router("Host(`a.test`)", &[], 0);
            secure["entryPoints"] = serde_json::json!(["websecure"]);
            let (d, _) = run(serde_json::json!({
                "adm": adm, "site": router("Host(`a.test`)", &[], 0), "tls": secure}));
            assert_eq!((open(&d), guarded(&d)), (2, 2), "{d}");
        }
        // A backend that is not converted.
        let mut adm = router("Host(`a.test`) && PathPrefix(`/admin`)", &["sso"], 0);
        adm["service"] = "tls".into();
        let (d, _) = run(serde_json::json!({
            "adm": adm, "site": router("Host(`a.test`)", &[], 0)}));
        assert!(
            d["routes"].as_array().is_some_and(|r| r
                .iter()
                // `/administrator` is refused with it.
                .any(|r| r["path_regex"] == "^/admin" && r["action"]["type"] == "respond")),
            "{d}"
        );
        // Headers only a pattern names, and a path shortened before asking.
        for mw in [&["rx"][..], &["strip", "sso"]] {
            let (d, _) = run(serde_json::json!({
                "a": router("Host(`a.test`) && PathPrefix(`/app`)", mw, 0)}));
            assert_eq!((open(&d), guarded(&d)), (0, 0), "{mw:?}: {d}");
        }
    }

    /// The operator's own route replaces an imported one only for the
    /// hosts, scheme and methods it serves.
    #[test]
    fn an_existing_route_takes_no_more_than_it_serves() {
        let dynamic = serde_json::json!({"http": {
            "routers": {
                "adm": {"rule": "(Host(`a.test`) || Host(`b.test`)) && PathPrefix(`/admin`)",
                        "service": "app", "entryPoints": ["web", "websecure"], "middlewares": ["sso"]}},
            "services": {"app": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
            "middlewares": {"sso": {"forwardAuth": {"address": "http://10.0.0.2/a"}}}}})
        .to_string();
        let run = |own: Value| {
            let mut route = serde_json::json!({"id": "own", "tenant": "t", "listeners": ["web"],
                "hosts": ["a.test"], "path_prefix": "/admin", "action": {"type": "respond", "status": 200}});
            for (k, v) in own.as_object().into_iter().flatten() {
                route[k] = v.clone();
            }
            let doc = serde_json::json!({"version": 1,
                "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                              {"name": "lan", "address": "0.0.0.0:81", "protocol": "http"},
                              {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}],
                "acme": {"directory_url": "https://ca.test/dir", "agree_to_terms": true, "contact": ["mailto:a@a.test"], "storage_dir": "/var/lib/x"}, "upstreams": [], "routes": [route]});
            let p =
                super::super::build(&doc, read(&dynamic).expect("read"), Some("t")).expect("plan");
            let config: ployrix_gateway_config::GatewayConfig =
                serde_json::from_value(p.document.clone()).expect("parses");
            config.validate().expect("valid");
            let mut kept: Vec<String> = p.document["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["middlewares"]["forward_auth"].is_object())
                .flat_map(|r| {
                    let texts = |k: &str| -> Vec<String> {
                        r[k].as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect()
                    };
                    let hosts = texts("hosts");
                    texts("listeners")
                        .iter()
                        .flat_map(|l| hosts.iter().map(move |h| format!("{l} {h}")))
                        .collect::<Vec<_>>()
                })
                .collect();
            kept.sort();
            kept
        };
        let all = [
            "lan a.test",
            "lan b.test",
            "tls a.test",
            "tls b.test",
            "web a.test",
            "web b.test",
        ];
        let but = |gone: &[&str]| -> Vec<&str> {
            all.iter().filter(|a| !gone.contains(*a)).copied().collect()
        };
        assert_eq!(run(serde_json::json!({})), but(&["web a.test"]));
        assert_eq!(
            run(serde_json::json!({"listeners": ["web", "lan"]})),
            but(&["web a.test", "lan a.test"])
        );
        for partial in [
            serde_json::json!({"methods": ["GET"]}),
            serde_json::json!({"headers": [{"name": "x-a", "value": "1"}]}),
            serde_json::json!({"priority": -1}),
        ] {
            assert_eq!(run(partial), all);
        }
    }

    #[test]
    fn a_cors_policy_is_converted_or_named() {
        let run = |headers: serde_json::Value| {
            let api = serde_json::json!({
                "routers": {"r@file": {"rule": "Host(`a.test`)", "service": "s", "entryPoints": ["web"],
                                       "middlewares": ["h@file"], "provider": "file"}},
                "services": {"s@file": {"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}},
                "middlewares": {"h@file": {"headers": headers}},
            });
            let imp = read(&api.to_string()).expect("read");
            let mw = imp.sites[0].locations[0].mw.clone();
            let said: Vec<String> = imp
                .skipped
                .iter()
                .map(|s| format!("{} {}", s.what, s.reason))
                .collect();
            (mw, said.join("\n"))
        };
        let (mw, said) = run(serde_json::json!({
            "accessControlAllowOriginList": ["https://app.test"],
            "accessControlAllowMethods": ["GET", "PUT"],
            "accessControlAllowHeaders": ["Authorization"],
            "accessControlAllowCredentials": true, "accessControlMaxAge": 100, "addVaryHeader": true}));
        let c = mw.cors.expect("cors");
        assert_eq!(c.allow_origins, ["https://app.test"]);
        assert_eq!(c.allow_methods, ["GET", "PUT"]);
        assert_eq!((c.allow_credentials, c.max_age_seconds), (true, 100));
        assert!(
            !said.contains("accessControl") && !said.contains("addVary"),
            "{said}"
        );
        for (bad, why) in [
            (
                serde_json::json!({"accessControlAllowOriginListRegex": ["https://.*"]}),
                "regular expressions",
            ),
            (
                serde_json::json!({"accessControlAllowOriginList": ["*"], "accessControlAllowCredentials": true}),
                "allow_credentials",
            ),
            (
                serde_json::json!({"accessControlAllowOriginList": ["https://*.a.test"]}),
                "no wildcard in Traefik",
            ),
            (
                serde_json::json!({"accessControlAllowMethods": ["PUT"]}),
                "no allowed origins",
            ),
        ] {
            let (mw, said) = run(bad);
            assert!(mw.cors.is_none() && said.contains(why), "{said}");
        }
        assert!(
            run(serde_json::json!({"customResponseHeaders": {"X-A": "1"}}))
                .0
                .cors
                .is_none()
        );
    }
}
