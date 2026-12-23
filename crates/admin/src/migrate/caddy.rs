//! Caddy: the JSON configuration (`caddy adapt --config Caddyfile`, or the
//! admin API's `/config/`). Servers on port 443 get Caddy's automatic HTTPS:
//! an ACME certificate per site and an HTTP → HTTPS redirect.

use base64::Engine as _;
use serde_json::Value;

use super::{Action, Group, Import, Location, Mw, Site, prefix_of};
use ployrix_gateway_config::HashBy;

const MAX_DEPTH: usize = 16;

pub fn read(text: &str) -> Result<Import, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| {
        format!(
            "Caddy's configuration is read as JSON ({e}): run caddy adapt --config Caddyfile \
             and paste its output"
        )
    })?;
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
    for (name, s) in servers {
        let listen: Vec<&str> = s["listen"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let port = |p: &str| listen.iter().any(|l| l.rsplit(':').next() == Some(p));
        let auto = &s["automatic_https"];
        let tls = port("443") && auto["disable"] != true;
        for l in &listen {
            if !matches!(l.rsplit(':').next(), Some("80" | "443")) {
                imp.skip(
                    format!("server {name}"),
                    *l,
                    "port other than 80/443: served on the gateway's HTTP(S) listeners",
                );
            }
        }
        // A server bound to some addresses only was reached by fewer
        // clients; the gateway serves every address.
        let hosts: Vec<Option<&str>> = listen.iter().map(|l| listen_host(l)).collect();
        let mut mw = Mw::default();
        let mut closed = None;
        if !hosts.is_empty() && hosts.iter().all(Option::is_some) {
            if hosts.iter().flatten().all(|h| is_loopback(h)) {
                mw.allow = vec!["127.0.0.0/8".into(), "::1".into()];
            } else {
                imp.skip(
                    format!("server {name}"),
                    listen.join(", "),
                    "the server listens on these addresses only; the gateway serves every address, so it answers 403 until you add an allow list for the clients that reached it",
                );
                closed = Some(403);
            }
        }
        if s["tls_connection_policies"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|p| p.get("client_authentication").is_some_and(|c| !c.is_null()))
        {
            imp.skip(
                format!("server {name}"),
                "client_authentication",
                "client certificates are not converted: the server's routes answer 403 until you add client_certificate to them",
            );
            closed = Some(403);
        }
        let ctx = Ctx {
            at: format!("server {name}"),
            hosts: Vec::new(),
            prefix: "/".into(),
            exact: false,
            mw,
            strip: false,
            root: None,
            closed,
            scopes: Vec::new(),
        };
        let before = imp.sites.len();
        routes(
            s["routes"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
            &ctx,
            tls,
            &mut imp,
            0,
        );
        let redirects = tls && auto["disable_redirects"] != true;
        if redirects {
            let hosts: Vec<String> = imp.sites[before..]
                .iter()
                .flat_map(|s| s.hosts.clone())
                .fold(Vec::new(), |mut acc, h| {
                    if !acc.contains(&h) {
                        acc.push(h);
                    }
                    acc
                });
            if !hosts.is_empty() {
                imp.add_site(Site {
                    at: format!("server {name} (automatic HTTPS redirect)"),
                    hosts,
                    tls: false,
                    locations: vec![Location {
                        at: format!("server {name}"),
                        prefix: "/".into(),
                        exact: false,
                        methods: Vec::new(),
                        action: Action::RedirectHttps(308),
                        mw: Mw::default(),
                    }],
                });
            }
        }
    }
    Ok(imp)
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

#[derive(Debug, Clone)]
struct Ctx {
    at: String,
    hosts: Vec<String>,
    prefix: String,
    exact: bool,
    mw: Mw,
    /// `handle_path`: the matched prefix is removed before proxying.
    strip: bool,
    root: Option<String>,
    /// Something protective here was not converted: the route answers
    /// this status instead of serving (fails closed).
    closed: Option<u16>,
    /// Earlier routes with a matcher whose handlers only adjust the request
    /// (`basic_auth /admin/*`, `header /api/* …`): they apply to the
    /// requests they match on the way to the routes after them.
    scopes: Vec<Scope>,
}

/// What a matched, adjusting-only route adds to the requests it matches.
#[derive(Debug, Clone)]
struct Scope {
    at: String,
    hosts: Vec<String>,
    prefix: String,
    exact: bool,
    mw: Mw,
    closed: Option<u16>,
}

fn routes(list: &[Value], parent: &Ctx, tls: bool, imp: &mut Import, depth: usize) {
    if depth > MAX_DEPTH {
        imp.skip(parent.at.clone(), "subroute", "nested too deeply");
        return;
    }
    // A route without matchers whose handlers only adjust the request
    // (encode, headers, vars, strip a prefix) applies to the routes after it.
    let mut base = parent.clone();
    // What earlier routes of this list answer: Caddy runs routes in order
    // and stops at the first that responds, so a later route for the same
    // requests is never reached (the gateway would prefer it when its path
    // is longer).
    let mut answered: Vec<Answered> = Vec::new();
    for (i, r) in list.iter().enumerate() {
        if !imp.spend() {
            return;
        }
        let at = format!("{} route {}", parent.at, i + 1);
        let parent = &base;
        let sets: Vec<&Value> = r["match"]
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let handlers = r["handle"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if sets.is_empty() && !handlers.is_empty() && handlers.iter().all(is_middleware) {
            let mut next = base.clone();
            for h in handlers {
                if !middleware(h, &mut next, imp) {
                    next.closed = Some(403);
                }
            }
            base = next;
            continue;
        }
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
        if !handlers.is_empty() && handlers.iter().all(is_middleware) {
            let scopes: Vec<Scope> = ctxs
                .into_iter()
                .map(|c| scope_of(handlers, c, imp))
                .collect();
            base.scopes.extend(scopes);
            continue;
        }
        let group = r["group"].as_str();
        let mut live = Vec::new();
        for ctx in &ctxs {
            live.extend(unshadowed(ctx.clone(), group, &answered, imp));
        }
        let ends = terminal(handlers, 0);
        if ends || group.is_some() {
            for c in ctxs {
                answered.push(Answered {
                    hosts: c.hosts,
                    prefix: c.prefix,
                    exact: c.exact,
                    group: group.map(str::to_owned),
                    ends,
                });
            }
        }
        for ctx in live {
            handle(handlers, ctx, tls, imp, depth);
        }
    }
}

/// The requests an earlier route takes: always when it responds, and from
/// the later routes of its group (Caddyfile `handle` blocks) in any case.
#[derive(Debug)]
struct Answered {
    hosts: Vec<String>,
    prefix: String,
    exact: bool,
    group: Option<String>,
    ends: bool,
}

/// Whether these handlers always respond (a proxy, a static answer, files,
/// or a subroute with a route for every request that does).
fn terminal(handlers: &[Value], depth: usize) -> bool {
    depth <= MAX_DEPTH
        && handlers
            .iter()
            .any(|h| match h["handler"].as_str().unwrap_or_default() {
                "reverse_proxy" | "static_response" | "file_server" => true,
                "subroute" => h["routes"].as_array().into_iter().flatten().any(|r| {
                    r["match"].as_array().is_none_or(Vec::is_empty)
                        && terminal(
                            r["handle"]
                                .as_array()
                                .map(Vec::as_slice)
                                .unwrap_or_default(),
                            depth + 1,
                        )
                }),
                _ => false,
            })
}

/// Whether a request for `host` always matches `pattern`.
fn host_covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix("*.").is_some_and(|parent| {
            host.strip_suffix(parent)
                .and_then(|l| l.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        })
}

/// `c` without the hosts and paths an earlier route answers; what is left
/// out is reported (the earlier route's answer is what Caddy gives).
fn unshadowed(c: Ctx, group: Option<&str>, answered: &[Answered], imp: &mut Import) -> Vec<Ctx> {
    let mut pieces = vec![c];
    for a in answered {
        if !(a.ends || (a.group.is_some() && a.group.as_deref() == group)) {
            continue;
        }
        let mut next = Vec::new();
        for c in pieces {
            if !within((&a.prefix, a.exact), (&c.prefix, c.exact)) {
                next.push(c);
                continue;
            }
            let (inside, outside): (Vec<String>, Vec<String>) = if a.hosts.is_empty() {
                (c.hosts.clone(), Vec::new())
            } else if c.hosts.is_empty() {
                // Every host: the earlier route takes only some of them.
                next.push(c);
                continue;
            } else {
                c.hosts
                    .iter()
                    .cloned()
                    .partition(|h| a.hosts.iter().any(|p| host_covers(p, h)))
            };
            if !a.hosts.is_empty() && inside.is_empty() {
                next.push(c);
                continue;
            }
            imp.skip(
                c.at.clone(),
                format!(
                    "{} {}",
                    if inside.is_empty() { "every host".to_owned() } else { inside.join(", ") },
                    c.prefix
                ),
                "never reached in Caddy (an earlier route answers these requests first): not converted, so the earlier route's answer stays",
            );
            if !outside.is_empty() {
                next.push(Ctx {
                    hosts: outside,
                    ..c
                });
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
    let closed = match obj
        .iter()
        .find(|(k, _)| !matches!(k.as_str(), "host" | "path"))
    {
        Some((k, _)) => {
            imp.skip(
                at,
                format!("{k} matcher"),
                "only host and path matchers are converted: what this route covers answers 403 until you convert it by hand",
            );
            Some(403)
        }
        None => parent.closed,
    };
    let parent = &Ctx {
        closed,
        ..parent.clone()
    };
    let hosts: Vec<String> = match obj.get("host").and_then(Value::as_array) {
        Some(h) => h
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_ascii_lowercase)
            .collect(),
        None => parent.hosts.clone(),
    };
    let paths: Vec<&str> = obj
        .get("path")
        .and_then(Value::as_array)
        .map(|p| p.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if paths.is_empty() {
        out.push(Ctx {
            at: at.to_owned(),
            hosts: hosts.clone(),
            ..parent.clone()
        });
    }
    for p in paths {
        let (prefix, exact) = if p == "*" || p == "/*" {
            ("/".to_owned(), false)
        } else if let Some(pre) = p.strip_suffix('*') {
            (prefix_of(pre), false)
        } else if p.contains('*') {
            imp.skip(at, p, "path patterns with * inside are not converted");
            continue;
        } else {
            (p.to_owned(), true)
        };
        if parent.prefix != "/" && !prefix.starts_with(&parent.prefix) {
            imp.skip(at, p, "a path outside its parent's path is not converted");
            continue;
        }
        out.push(Ctx {
            at: at.to_owned(),
            hosts: hosts.clone(),
            prefix,
            exact,
            ..parent.clone()
        });
    }
    out
}

/// What adjusting-only handlers add for the requests `c` matches.
fn scope_of(handlers: &[Value], c: Ctx, imp: &mut Import) -> Scope {
    let mut delta = Ctx {
        mw: Mw::default(),
        strip: false,
        root: None,
        scopes: Vec::new(),
        ..c
    };
    for h in handlers {
        if !middleware(h, &mut delta, imp) {
            delta.closed = Some(403);
        }
    }
    if delta.strip || delta.root.is_some() {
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
        prefix: delta.prefix,
        exact: delta.exact,
        mw: delta.mw,
        closed: delta.closed,
    }
}

/// Whether every path the gateway matches for `inner` is also matched by
/// `outer` (prefixes match whole segments).
fn within(outer: (&str, bool), inner: (&str, bool)) -> bool {
    match outer {
        (o, true) => inner.1 && inner.0 == o,
        ("/", false) => true,
        (o, false) => inner.0 == o || inner.0.strip_prefix(o).is_some_and(|r| r.starts_with('/')),
    }
}

/// Whether a request for `host` can match a scope for `pattern`. A wildcard
/// route overlapping one name of a scope counts as inside: the scope's
/// restriction then covers the whole wildcard (stricter, never wider).
fn host_overlaps(host: &str, pattern: &str) -> bool {
    let one = |name: &str, wild: &str| {
        wild.strip_prefix("*.").is_some_and(|parent| {
            name.strip_suffix(parent)
                .and_then(|l| l.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        })
    };
    host == pattern || one(host, pattern) || one(pattern, host)
}

/// The locations `loc` becomes once the scopes before it apply: covered
/// paths take the scope's additions; a broader location gets a narrower
/// copy for the scope's paths, so they are not served without them.
fn apply_scope(
    pieces: Vec<(Vec<String>, Location)>,
    s: &Scope,
    imp: &mut Import,
) -> Vec<(Vec<String>, Location)> {
    let mut out = Vec::new();
    for (hosts, loc) in pieces {
        let (inside, outside): (Vec<String>, Vec<String>) = if s.hosts.is_empty() {
            (hosts, Vec::new())
        } else {
            hosts
                .into_iter()
                .partition(|h| s.hosts.iter().any(|p| host_overlaps(h, p)))
        };
        if inside.is_empty() {
            out.push((outside, loc));
            continue;
        }
        if !outside.is_empty() {
            out.push((outside, loc.clone()));
        }
        let scope = (s.prefix.as_str(), s.exact);
        if within(scope, (&loc.prefix, loc.exact)) {
            let l = scoped(loc, s, imp);
            out.push((inside, l));
        } else if within((&loc.prefix, loc.exact), scope) {
            let narrow = Location {
                prefix: s.prefix.clone(),
                exact: s.exact,
                ..loc.clone()
            };
            let narrow = scoped(narrow, s, imp);
            out.push((inside.clone(), loc));
            out.push((inside, narrow));
        } else {
            out.push((inside, loc));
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
    for (k, v) in &s.mw.request_headers {
        loc.mw
            .request_headers
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    for (k, v) in &s.mw.response_headers {
        loc.mw
            .response_headers
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    loc.mw.compress |= s.mw.compress;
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

fn handle(list: &[Value], mut ctx: Ctx, tls: bool, imp: &mut Import, depth: usize) {
    let mut action = None;
    for h in list {
        if !imp.spend() {
            return;
        }
        let kind = h["handler"].as_str().unwrap_or_default();
        let a = match kind {
            "subroute" => {
                routes(
                    h["routes"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    &ctx,
                    tls,
                    imp,
                    depth + 1,
                );
                return;
            }
            _ if is_middleware(h) => {
                if !middleware(h, &mut ctx, imp) {
                    ctx.closed = Some(403);
                }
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
        (None, None) => return,
    };
    if ctx.hosts.is_empty() {
        imp.skip(
            ctx.at.clone(),
            "route without host",
            "routes for every host: add a catch-all route by hand",
        );
        return;
    }
    let mut pieces = vec![(
        ctx.hosts.clone(),
        Location {
            at: ctx.at.clone(),
            prefix: ctx.prefix.clone(),
            exact: ctx.exact,
            methods: Vec::new(),
            action,
            mw: ctx.mw.clone(),
        },
    )];
    for s in &ctx.scopes {
        if !imp.spend() {
            return;
        }
        pieces = apply_scope(pieces, s, imp);
    }
    for (hosts, loc) in pieces {
        imp.add_site(Site {
            at: ctx.at.clone(),
            hosts,
            tls,
            locations: vec![loc],
        });
    }
}

fn static_response(h: &Value, ctx: &Ctx, imp: &mut Import) -> Action {
    let code = h["status_code"]
        .as_u64()
        .or_else(|| h["status_code"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(200);
    let code = u16::try_from(code).unwrap_or(200);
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
                    imp.skip(
                        ctx.at.clone(),
                        format!("redir {loc}"),
                        "only redirects to another origin with the same path are converted: the route answers 503 until you add it by hand",
                    );
                    Action::Respond(503)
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
        "rewrite" => ctx.strip = true,
        "encode" => ctx.mw.compress = true,
        "headers" => headers(h, ctx, imp),
        "log" => imp.default_applies(ctx.at.clone(), "log"),
        "authentication" => {
            let accounts = h
                .pointer("/providers/http_basic/accounts")
                .and_then(Value::as_array);
            // No account at all would leave the route open.
            let mut ok = accounts.is_some_and(|a| !a.is_empty());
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

fn headers(h: &Value, ctx: &mut Ctx, imp: &mut Import) {
    for (side, target) in [
        ("request", &mut ctx.mw.request_headers),
        ("response", &mut ctx.mw.response_headers),
    ] {
        let Some(ops) = h[side].as_object() else {
            continue;
        };
        for (op, v) in ops {
            match op.as_str() {
                "set" | "add" => {
                    for (k, vals) in v.as_object().into_iter().flatten() {
                        match vals
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                        {
                            Some(val) if !val.contains('{') => {
                                target.insert(k.clone(), val.to_owned());
                            }
                            _ => imp.skip(
                                ctx.at.clone(),
                                format!("header {k}"),
                                "headers built from placeholders are not converted",
                            ),
                        }
                    }
                }
                "deferred" | "require" => {}
                other => imp.skip(
                    ctx.at.clone(),
                    format!("header {other}"),
                    "only set and add are converted",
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
        targets,
        balancing,
        sticky,
        tls,
        hash_by,
        health_check,
        ..Group::default()
    });
    for (k, vals) in h
        .pointer("/headers/request/set")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        match vals
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
        {
            Some(v) if !v.contains('{') => {
                ctx.mw.request_headers.insert(k.clone(), v.to_owned());
            }
            _ => imp.skip(
                ctx.at.clone(),
                format!("header_up {k}"),
                "headers built from placeholders are not converted",
            ),
        }
    }
    let rewrite = (ctx.strip && ctx.prefix != "/").then(|| "/".to_owned());
    Some(Action::Proxy { group, rewrite })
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
                prefix: "/".into(),
                exact: false,
                mw: Mw::default(),
                strip: false,
                root: None,
                closed: None,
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
        assert!(matches!(&api.action, Action::Proxy { rewrite: Some(w), .. } if w == "/"));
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
        let t = std::time::Instant::now();
        let r = super::super::plan(
            &serde_json::json!({}),
            &super::super::Request {
                source: super::super::Source::Caddy,
                text: doc.to_string(),
                tenant: None,
            },
        );
        assert!(r.err().unwrap_or_default().contains("conversion steps"));
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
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
        assert!(within(("/", false), ("/x", true)));
        assert!(within(("/admin", false), ("/admin/x", false)));
        assert!(within(("/admin", false), ("/admin", true)));
        assert!(!within(("/admin", false), ("/administrator", false)));
        assert!(!within(("/admin", true), ("/admin", false)));
        assert!(host_overlaps("a.example.com", "*.example.com"));
        assert!(host_overlaps("*.example.com", "a.example.com"));
        assert!(!host_overlaps("a.b.example.com", "*.example.com"));
        assert!(!host_overlaps("example.com", "*.example.com"));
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
}
