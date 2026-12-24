//! Traefik: the dynamic configuration as JSON (`http.routers`,
//! `http.services`, `http.middlewares`, as in a file provider's file) or the
//! API's `/api/rawdata` answer. YAML or TOML files are converted to JSON
//! first (for example `yq -o=json`).

use serde_json::{Map, Value};

use std::collections::{BTreeSet, HashSet};

use super::{Action, ForwardAuth, Group, Import, Location, Mw, Site, prefix_of};

/// Most alternatives one rule may expand to.
const MAX_ALTERNATIVES: usize = 32;
const MAX_RULE: usize = 4096;
const MAX_CHAIN_DEPTH: usize = 8;

pub fn read(text: &str) -> Result<Import, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| {
        format!(
            "Traefik's configuration is read as JSON ({e}): convert a YAML or TOML file first \
             (for example yq -o=json), or paste the answer of /api/rawdata"
        )
    })?;
    let (http, raw) = match v.get("http") {
        Some(h) => (h.clone(), false),
        None if v.get("routers").is_some() => (v.clone(), true),
        None => return Err("no http.routers found (nor /api/rawdata's routers)".into()),
    };
    let empty = Map::new();
    let obj = |k: &str| {
        http.get(k)
            .and_then(Value::as_object)
            .unwrap_or(&empty)
            .clone()
    };
    let (routers, services, middlewares) = (obj("routers"), obj("services"), obj("middlewares"));
    let transports = obj("serversTransports");
    let mut imp = Import::default();
    for k in ["tcp", "udp"] {
        if v.get(k).is_some() {
            imp.skip(
                k,
                format!("{k} routers"),
                "TCP/UDP routes are added by hand (tcp_routes)",
            );
        }
    }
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
        for k in ["tcpRouters", "udpRouters"] {
            if v.get(k)
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
            {
                imp.skip(k, k, "TCP/UDP routes are added by hand (tcp_routes)");
            }
        }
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
    // Traefik asks the router with the highest priority first; without one
    // of its own, a router's is the length of its rule.
    // Which of two equal ones wins is not defined there: the protected one
    // comes first here.
    let mut order = Vec::with_capacity(routers.len());
    for (name, v) in &routers {
        let open = !protected(v, name, &r, &mut imp);
        order.push((std::cmp::Reverse(priority(v)), open, name, v));
    }
    order.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    let mut seen = Seen {
        any_tls: routers.values().any(|v| {
            v.get("tls").is_some_and(|t| !t.is_null()) || entry_points(v).any(is_tls_entry)
        }),
        ..Seen::default()
    };
    // Counts on hosts that have a path expression only (`in_source_order`).
    let mut place = i32::try_from(order.len()).unwrap_or(i32::MAX);
    for (_, _, name, router) in order {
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
    close(&mut imp, &seen);
    Ok(imp)
}

struct Refs<'a> {
    services: &'a Map<String, Value>,
    middlewares: &'a Map<String, Value>,
    /// The file provider's `serversTransports`.
    transports: &'a Map<String, Value>,
    /// The file provider's `tls.options`.
    tls_options: &'a Value,
}

fn refs_default_unseen(r: &Refs<'_>) -> bool {
    r.tls_options.get("default").is_none()
}

/// Why a router's TLS options may turn visitors away: they ask for client
/// certificates, or cannot be seen.
fn client_certificates(r: &Value, tls: bool, refs: &Refs<'_>) -> Option<&'static str> {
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

/// What `by` (a router, a service, a chain) means with `name`: that very
/// name, or the one of its own provider. Another provider's is never meant:
/// Traefik would not find it either, and it may be a different thing.
fn lookup<'a>(m: &'a Map<String, Value>, name: &str, by: &str) -> Option<(&'a String, &'a Value)> {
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

fn entry_points(router: &Value) -> impl Iterator<Item = &str> {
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
}

/// Requests a router with a higher priority answers.
struct Claim {
    tls: bool,
    host: String,
    prefix: String,
    exact: bool,
    regex: Option<String>,
    methods: Vec<String>,
    protected: bool,
    /// The router's middlewares, as written.
    middlewares: Value,
}

impl Claim {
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
        if self.tls != tls || self.host != host || !path {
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
    let tls = r.get("tls").is_some_and(|t| !t.is_null()) || entry_points(r).any(is_tls_entry);
    if client_certificates(r, tls, refs).is_some() {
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

/// A protected router that is left out: its hosts are closed.
fn left_out(rule: &str, seen: &mut Seen) {
    match parse_rule(rule).ok().and_then(|e| rule_hosts(&e)) {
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

fn router_of(name: &str, r: &Value, refs: &Refs<'_>, imp: &mut Import, seen: &mut Seen) {
    let at = format!("router {name}");
    let Some(rule) = r["rule"].as_str() else {
        imp.skip(at, "rule", "has no rule");
        return;
    };
    let alts = match parse_rule(rule).and_then(|e| alternatives(&e, imp)) {
        Ok(a) => a,
        Err(e) => {
            imp.skip(at, rule, &format!("rule not converted: {e}"));
            if protected(r, name, refs, imp) {
                left_out(rule, seen);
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
    let own_tls = r.get("tls").is_some_and(|t| !t.is_null());
    let tls = own_tls || entry.iter().any(|e| is_tls_entry(e));
    // Without `tls` of its own, a router also answers plain HTTP on `web`,
    // and one without entry points answers on all of them. A protected one
    // is kept on both, or an open router would serve its paths on the other.
    let both = guarded
        && !own_tls
        && if tls {
            entry.iter().any(|e| !is_tls_entry(e))
        } else {
            entry.is_empty() && seen.any_tls
        };
    let schemes: &[bool] = match (both, tls) {
        (true, _) => &[true, false],
        (false, true) => &[true],
        (false, false) => &[false],
    };
    // Other entry points may listen on a private address or port; the
    // gateway serves every address, so the router fails closed.
    let mut ok = true;
    if let Some(why) = client_certificates(r, tls, refs) {
        imp.skip(at.clone(), "tls.options", why);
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
        return;
    };
    let group = service(svc_name, name, refs, imp);

    // Middlewares, in order; chains are expanded.
    let mut mw = Mw::default();
    let mut strip: Option<String> = None;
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
            "redirectScheme" if cfg["scheme"] == "https" => {
                let permanent = cfg["permanent"].as_bool().unwrap_or(false);
                redirect_https = Some(if permanent { 301 } else { 302 });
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
            "stripPrefix" => match cfg["prefixes"].as_array().map(Vec::as_slice) {
                Some([Value::String(p)]) => strip = Some(prefix_of(p)),
                _ => {
                    imp.skip(at.clone(), mat, "only one strip prefix is converted");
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
            "forwardAuth" if strip.is_some() => {
                imp.skip(
                    at.clone(),
                    format!("{mat} (forwardAuth)"),
                    "stripPrefix comes before it, so Traefik asks about the shortened path; the gateway asks about the visitor's: adapt the service's rules and add it by hand",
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
        let redirect_https = redirect_https.filter(|_| !(both && tls));
        if alt.hosts.is_empty() {
            imp.skip(
                at.clone(),
                rule,
                "routers without Host() match every host: add a catch-all route by hand",
            );
            if guarded {
                seen.all_closed = true;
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
        let mut hidden = Vec::new();
        let mut hosts = std::mem::take(&mut alt.hosts);
        hosts.retain(|h| {
            let mut whole = false;
            for c in &seen.claims {
                match c.covers(tls, h, &alt) {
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
            }
            !whole
        });
        alt.hosts = hosts;
        if !hidden.is_empty() {
            imp.skip(
                at.clone(),
                format!("{} {}", hidden.join(", "), alt.prefix),
                "another router comes first for these requests in Traefik (a higher priority, or the same one): left out",
            );
        }
        if alt.hosts.is_empty() {
            continue;
        }
        seen.claims.extend(alt.hosts.iter().map(|h| Claim {
            tls,
            host: h.clone(),
            prefix: alt.prefix.clone(),
            exact: alt.exact,
            regex: alt.regex.clone(),
            methods: alt.methods.clone(),
            protected: guarded,
            middlewares: r["middlewares"].clone(),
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
                match &strip {
                    Some(p) if *p == alt.prefix && !alt.exact => Action::Proxy {
                        group: g.clone(),
                        rewrite: Some("/".to_owned()),
                    },
                    Some(p) => {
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
enum Expr {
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

fn parse_rule(rule: &str) -> Result<Expr, String> {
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
                rewrite: Some("/".into())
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
        let t = std::time::Instant::now();
        let r = super::super::plan(
            &serde_json::json!({}),
            &super::super::Request {
                source: super::super::Source::Traefik,
                text: doc.to_string(),
                tenant: None,
            },
        );
        let e = r.err().unwrap_or_default();
        assert!(e.contains("conversion steps"), "{e}");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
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
