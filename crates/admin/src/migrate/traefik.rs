//! Traefik: the dynamic configuration as JSON (`http.routers`,
//! `http.services`, `http.middlewares`, as in a file provider's file) or the
//! API's `/api/rawdata` answer. YAML or TOML files are converted to JSON
//! first (for example `yq -o=json`).

use serde_json::{Map, Value};

use super::{Action, Group, Import, Location, Mw, Site, prefix_of};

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
    };
    for (name, router) in &routers {
        router_of(name, router, &r, &mut imp);
    }
    Ok(imp)
}

struct Refs<'a> {
    services: &'a Map<String, Value>,
    middlewares: &'a Map<String, Value>,
}

/// `name`, `name@provider`, or the router's provider appended.
fn lookup<'a>(
    m: &'a Map<String, Value>,
    name: &str,
    router: &str,
) -> Option<(&'a String, &'a Value)> {
    if let Some(kv) = m.get_key_value(name) {
        return Some(kv);
    }
    if !name.contains('@') {
        if let Some((_, provider)) = router.split_once('@')
            && let Some(kv) = m.get_key_value(&format!("{name}@{provider}"))
        {
            return Some(kv);
        }
        return m
            .iter()
            .find(|(k, _)| k.split_once('@').is_some_and(|(n, _)| n == name));
    }
    None
}

fn router_of(name: &str, r: &Value, refs: &Refs<'_>, imp: &mut Import) {
    let at = format!("router {name}");
    let Some(rule) = r["rule"].as_str() else {
        imp.skip(at, "rule", "has no rule");
        return;
    };
    let alts = match parse_rule(rule).and_then(|e| alternatives(&e)) {
        Ok(a) => a,
        Err(e) => {
            imp.skip(at, rule, &format!("rule not converted: {e}"));
            return;
        }
    };
    if r.get("priority").is_some() {
        imp.skip(
            at.clone(),
            "priority",
            "the gateway orders routes itself (exact paths, then longest prefixes)",
        );
    }
    let entry: Vec<&str> = r["entryPoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let tls = r.get("tls").is_some_and(|t| !t.is_null())
        || entry.iter().any(|e| matches!(*e, "websecure" | "https"));
    // Other entry points may listen on a private address or port; the
    // gateway serves every address, so the router fails closed.
    let mut ok = true;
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
    let mut names: Vec<(String, usize)> = r["middlewares"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| (s.to_owned(), 0))
        .rev()
        .collect();
    while let Some((m, depth)) = names.pop() {
        if !imp.spend() {
            return;
        }
        let Some((key, def)) = lookup(refs.middlewares, &m, name) else {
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
                        names.push((c.to_owned(), depth + 1));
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
                    for (k, v) in cfg[field].as_object().into_iter().flatten() {
                        match v.as_str() {
                            Some(v) if !v.is_empty() => {
                                list.insert(k.clone(), v.to_owned());
                            }
                            _ => imp.skip(
                                at.clone(),
                                format!("{mat}: remove {k}"),
                                "removing headers is not converted",
                            ),
                        }
                    }
                }
                let other: Vec<&String> = cfg
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k)
                    .filter(|k| {
                        !matches!(k.as_str(), "customRequestHeaders" | "customResponseHeaders")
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
                if cfg.get("ipStrategy").is_some() {
                    imp.skip(
                        at.clone(),
                        format!("{mat}: ipStrategy"),
                        "the gateway uses its trusted-proxy settings",
                    );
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
    // Left out, the router's paths would be served by a broader one: it
    // answers 403 instead.
    if !ok {
        imp.skip(
            at.clone(),
            "the router",
            "a protection it needs was not converted: it answers 403 until you add it by hand",
        );
    }

    for alt in alts {
        if alt.hosts.is_empty() {
            imp.skip(
                at.clone(),
                rule,
                "routers without Host() match every host: add a catch-all route by hand",
            );
            continue;
        }
        if ok && let Some((w, code)) = &redirect_www {
            for host in alt.hosts {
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
                        at: at.clone(),
                        prefix: alt.prefix.clone(),
                        exact: alt.exact,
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
        imp.add_site(Site {
            at: at.clone(),
            hosts: alt.hosts,
            tls,
            locations: vec![Location {
                at: at.clone(),
                prefix: alt.prefix,
                exact: alt.exact,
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
    let name = key.split('@').next().unwrap_or(key).to_owned();
    if imp.groups.iter().any(|g| g.name == name) {
        return Some(name);
    }
    let Some(lb) = def.get("loadBalancer") else {
        imp.skip(
            at,
            svc,
            "only loadBalancer services are converted (not weighted, mirroring or failover)",
        );
        return None;
    };
    let mut targets = Vec::new();
    for s in lb["servers"].as_array().into_iter().flatten() {
        let url = s["url"].as_str().unwrap_or_default();
        match url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("h2c://"))
        {
            Some(rest) => {
                let host = rest.split('/').next().unwrap_or(rest);
                let host = if host.contains(':') && !host.ends_with(']') {
                    host.to_owned()
                } else {
                    format!("{host}:80")
                };
                let weight = s["weight"]
                    .as_u64()
                    .map_or(1, |w| u32::try_from(w).unwrap_or(1000));
                targets.push((host, weight.max(1)));
            }
            None => imp.skip(at.clone(), url, "only plain HTTP backends are converted"),
        }
    }
    for k in ["healthCheck", "sticky"] {
        if lb.get(k).is_some() {
            imp.skip(at.clone(), k, "set this on the upstream by hand");
        }
    }
    imp.add_group(Group {
        name: name.clone(),
        targets,
        balancing: None,
    });
    Some(name)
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
    methods: Vec<String>,
    path_set: bool,
}

/// The rule as alternatives (disjunctive form), each with hosts, one path
/// and methods.
fn alternatives(e: &Expr) -> Result<Vec<Alt>, String> {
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
                    if !a.prefix.starts_with('/') || a.prefix.contains('{') {
                        return Err("path patterns are not converted".into());
                    }
                }
                "Method" => a
                    .methods
                    .extend(args.iter().map(|m| m.to_ascii_uppercase())),
                other => return Err(format!("{other}() is not converted")),
            }
        }
        a.hosts = hosts.unwrap_or_default();
        // Alternatives that differ only in hosts become one.
        match out
            .iter_mut()
            .find(|o| o.prefix == a.prefix && o.exact == a.exact && o.methods == a.methods)
        {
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
    use super::*;

    #[test]
    fn rules_become_alternatives() {
        let a =
            alternatives(&parse_rule("Host(`a.test`) || Host(`b.test`)").expect("p")).expect("a");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].hosts, vec!["a.test", "b.test"]);
        let a = alternatives(&parse_rule("(Host(`a.test`) || Host(`B.test`)) && PathPrefix(`/api/`) && Method(`GET`, `POST`)").expect("p")).expect("a");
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
                parse_rule(bad).and_then(|e| alternatives(&e)).is_err(),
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
                "sso": {"forwardAuth": {"address": "http://sso:9000"}}
            }
        }});
        let imp = read(&dynamic.to_string()).expect("read");
        assert_eq!(
            imp.groups[0].targets,
            vec![("10.0.0.1:8080".into(), 1), ("app2:8080".into(), 1)]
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
        for part in [
            "api@internal",
            "forwardAuth",
            "stsSeconds",
            "remove X-Drop",
            "healthCheck",
        ] {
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
}
