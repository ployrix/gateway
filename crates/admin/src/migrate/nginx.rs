//! NGINX configuration: `server` blocks (inside `http` or alone, as in
//! `conf.d` files), their `location`s and the `upstream`s they use.
//! `include` is reported, never followed.

use std::collections::BTreeMap;

use super::{Action, Group, Import, Location, Mw, Site, prefix_of};
use ployrix_gateway_config::HashBy;

const MAX_DEPTH: usize = 16;
const MAX_DIRECTIVES: usize = 50_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub line: usize,
    pub block: Option<Vec<Directive>>,
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Open,
    Close,
    End,
}

fn tokens(text: &str) -> Result<Vec<(Tok, usize)>, String> {
    let mut out = Vec::new();
    let mut line = 1;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\n' => line += 1,
            c if c.is_whitespace() => {}
            '#' => {
                for c in it.by_ref() {
                    if c == '\n' {
                        line += 1;
                        break;
                    }
                }
            }
            '{' => out.push((Tok::Open, line)),
            '}' => out.push((Tok::Close, line)),
            ';' => out.push((Tok::End, line)),
            '"' | '\'' => {
                let start = line;
                let mut w = String::new();
                loop {
                    match it.next() {
                        None => return Err(format!("line {start}: unterminated quote")),
                        Some('\\') => {
                            if let Some(n) = it.next() {
                                w.push(n);
                            }
                        }
                        Some(q) if q == c => break,
                        Some(ch) => {
                            if ch == '\n' {
                                line += 1;
                            }
                            w.push(ch);
                        }
                    }
                }
                out.push((Tok::Word(w), start));
            }
            c => {
                let mut w = String::from(c);
                while let Some(&n) = it.peek() {
                    // `${var}` keeps its braces.
                    if n == '{' && w.ends_with('$') {
                        for ch in it.by_ref() {
                            w.push(ch);
                            if ch == '}' {
                                break;
                            }
                        }
                        continue;
                    }
                    if n.is_whitespace() || matches!(n, ';' | '{' | '}') {
                        break;
                    }
                    w.push(n);
                    it.next();
                }
                out.push((Tok::Word(w), line));
            }
        }
    }
    Ok(out)
}

/// The configuration as a tree of directives.
pub fn parse(text: &str) -> Result<Vec<Directive>, String> {
    let toks = tokens(text)?;
    let mut pos = 0;
    let mut count = 0;
    let out = block(&toks, &mut pos, 0, &mut count)?;
    if pos < toks.len() {
        return Err(format!("line {}: unexpected '}}'", toks[pos].1));
    }
    Ok(out)
}

fn block(
    toks: &[(Tok, usize)],
    pos: &mut usize,
    depth: usize,
    count: &mut usize,
) -> Result<Vec<Directive>, String> {
    if depth > MAX_DEPTH {
        return Err("blocks are nested too deeply".into());
    }
    let mut out = Vec::new();
    while let Some((t, line)) = toks.get(*pos) {
        match t {
            Tok::Close if depth > 0 => {
                *pos += 1;
                return Ok(out);
            }
            Tok::Close => return Err(format!("line {line}: unexpected '}}'")),
            Tok::Open | Tok::End => return Err(format!("line {line}: missing directive name")),
            Tok::Word(name) => {
                *count += 1;
                if *count > MAX_DIRECTIVES {
                    return Err("too many directives".into());
                }
                let (name, line) = (name.clone(), *line);
                *pos += 1;
                let mut args = Vec::new();
                loop {
                    match toks.get(*pos) {
                        Some((Tok::Word(w), _)) => {
                            args.push(w.clone());
                            *pos += 1;
                        }
                        Some((Tok::End, _)) => {
                            *pos += 1;
                            out.push(Directive {
                                name,
                                args,
                                line,
                                block: None,
                            });
                            break;
                        }
                        Some((Tok::Open, _)) => {
                            *pos += 1;
                            let inner = block(toks, pos, depth + 1, count)?;
                            out.push(Directive {
                                name,
                                args,
                                line,
                                block: Some(inner),
                            });
                            break;
                        }
                        Some((Tok::Close, l)) => {
                            return Err(format!("line {l}: missing ';' after {name}"));
                        }
                        None => return Err(format!("line {line}: missing ';' after {name}")),
                    }
                }
            }
        }
    }
    if depth > 0 {
        return Err("missing '}' at the end".into());
    }
    Ok(out)
}

/// Directives whose job the gateway does itself.
const DEFAULTS: &[&str] = &[
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_prefer_server_ciphers",
    "ssl_session_cache",
    "ssl_session_timeout",
    "ssl_session_tickets",
    "ssl_stapling",
    "ssl_stapling_verify",
    "ssl_dhparam",
    "ssl_ecdh_curve",
    "http2",
    "access_log",
    "error_log",
    "charset",
    "server_tokens",
    "sendfile",
    "tcp_nopush",
    "tcp_nodelay",
    "keepalive_timeout",
    "keepalive_requests",
    "proxy_http_version",
    "proxy_buffering",
    "proxy_buffers",
    "proxy_buffer_size",
    "proxy_busy_buffers_size",
    "proxy_redirect",
    "proxy_request_buffering",
    "types_hash_max_size",
    "server_names_hash_bucket_size",
    "default_type",
    "gzip_vary",
    "gzip_proxied",
    "gzip_comp_level",
    "gzip_types",
    "gzip_min_length",
    "gzip_http_version",
    "gzip_buffers",
    "gzip_disable",
    "resolver",
    "resolver_timeout",
    "log_format",
    "types",
    "worker_processes",
    "worker_connections",
    "worker_rlimit_nofile",
    "events",
    "pid",
    "user",
    "multi_accept",
    "use",
];

/// Request headers NGINX setups set that the gateway sends itself.
const OWN_HEADERS: &[&str] = &[
    "host",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "upgrade",
    "connection",
];

pub fn read(text: &str) -> Result<super::Import, String> {
    let tree = parse(text)?;
    let mut imp = Import::default();
    let mut servers = Vec::new();
    // What the `http` level sets, inherited by every server (access rules
    // and protection included, as in NGINX).
    let mut top = Ctx::default();
    walk_top(&tree, &mut imp, &mut servers, &mut top);
    if servers.is_empty() {
        return Err("no server block found (give the http block or the server blocks)".into());
    }
    for s in servers {
        server(&s, &mut imp, &top);
        if imp.exhausted() {
            return Err(super::too_much_work());
        }
    }
    Ok(imp)
}

fn at(d: &Directive) -> String {
    format!("line {}", d.line)
}

fn text(d: &Directive) -> String {
    let mut s = d.name.clone();
    for a in &d.args {
        s.push(' ');
        s.push_str(a);
    }
    s
}

fn walk_top(tree: &[Directive], imp: &mut Import, servers: &mut Vec<Directive>, top: &mut Ctx) {
    for d in tree {
        match (d.name.as_str(), &d.block) {
            ("http", Some(b)) => walk_top(b, imp, servers, top),
            ("server", Some(_)) => servers.push(d.clone()),
            ("upstream", Some(b)) => upstream(d, b, imp),
            ("stream", Some(_)) => imp.skip(
                at(d),
                "stream { … }",
                "TCP/UDP proxying: add tcp_routes by hand",
            ),
            ("mail", Some(_)) => imp.skip(
                at(d),
                "mail { … }",
                "mail proxying is not a gateway feature",
            ),
            ("include", _) => include(d, top, imp, true),
            _ => context(d, top, imp),
        }
    }
}

/// Included files are never read. Ones that hold only proxy, FastCGI, type
/// or TLS settings are reported; files of server blocks (`conf.d`,
/// `sites-enabled`) at the `http` level are asked for; any other may hold
/// access rules, so the scope it sits in answers 403 until its content is
/// pasted in place of the `include`.
fn include(d: &Directive, ctx: &mut Ctx, imp: &mut Import, http_level: bool) {
    let path = d.args.first().map_or("", String::as_str);
    let file = path.rsplit('/').next().unwrap_or(path);
    let settings_only = matches!(
        file,
        "proxy_params"
            | "fastcgi_params"
            | "fastcgi.conf"
            | "uwsgi_params"
            | "scgi_params"
            | "mime.types"
            | "options-ssl-nginx.conf"
            | "ssl-params.conf"
    );
    let server_files = http_level
        && ["conf.d/", "sites-enabled/", "sites-available/"]
            .iter()
            .any(|f| path.contains(f));
    if settings_only {
        imp.default_applies(at(d), text(d));
    } else if server_files {
        imp.skip(
            at(d),
            text(d),
            "included files are not read: paste the server blocks they hold too",
        );
    } else {
        ctx.guards.insert("include", (403, text(d)));
        imp.skip(
            at(d),
            text(d),
            "included files are not read and may hold access rules: this scope answers 403 until you paste the file's content in place of the include",
        );
    }
}

fn upstream(d: &Directive, body: &[Directive], imp: &mut Import) {
    let Some(name) = d.args.first() else {
        imp.skip(at(d), "upstream", "has no name");
        return;
    };
    let mut targets = Vec::new();
    let mut balancing = None;
    let mut sticky = None;
    let mut hash_by = HashBy::Client;
    for s in body {
        match s.name.as_str() {
            "server" => {
                let Some(addr) = s.args.first() else { continue };
                let mut weight = 1;
                let mut keep = true;
                for opt in &s.args[1..] {
                    if let Some(w) = opt.strip_prefix("weight=") {
                        weight = w.parse().unwrap_or(1);
                    } else if opt == "backup" {
                        keep = false;
                        imp.skip(
                            at(s),
                            text(s),
                            "backup servers: set the upstream's fallback by hand",
                        );
                    } else if opt == "down" {
                        keep = false;
                    } else if opt.starts_with("max_fails=") || opt.starts_with("fail_timeout=") {
                        imp.default_applies(at(s), opt.clone());
                    } else {
                        imp.skip(at(s), opt.clone(), "server option not converted");
                    }
                }
                if keep {
                    targets.push((address(addr), weight));
                }
            }
            "least_conn" => balancing = Some("least_connections"),
            "ip_hash" => balancing = Some("consistent_hash"),
            "hash" => {
                balancing = Some("consistent_hash");
                match s.args.first().and_then(|key| hash_key(key)) {
                    Some(by) => hash_by = by,
                    None => imp.skip(
                        at(s),
                        text(s),
                        "hashing uses the client address, not this key",
                    ),
                }
            }
            "sticky" if s.args.first().is_some_and(|a| a == "cookie") => {
                let age = s
                    .args
                    .iter()
                    .find_map(|a| a.strip_prefix("expires="))
                    .and_then(seconds);
                sticky = Some(super::sticky(s.args.get(1).map(String::as_str), age));
            }
            "keepalive" | "keepalive_timeout" | "keepalive_requests" => {
                imp.default_applies(at(s), text(s));
            }
            _ => imp.skip(at(s), text(s), "not converted"),
        }
    }
    imp.add_group(Group {
        name: name.clone(),
        targets,
        balancing,
        sticky,
        hash_by,
        ..Group::default()
    });
}

/// The key of a `hash` directive, when it is one variable known here.
fn hash_key(key: &str) -> Option<HashBy> {
    let name = |prefix: &str| {
        let n = key.strip_prefix(prefix)?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        (!n.is_empty() && n.len() <= 64 && n.bytes().all(plain)).then(|| n.to_owned())
    };
    match key {
        "$remote_addr" | "$binary_remote_addr" => Some(HashBy::Client),
        "$uri" | "$document_uri" => Some(HashBy::Path),
        "$request_uri" => Some(HashBy::Uri),
        "$host" | "$http_host" => Some(HashBy::Header("host".into())),
        _ => name("$http_")
            .map(|n| HashBy::Header(n.replace('_', "-")))
            .or_else(|| name("$cookie_").map(HashBy::Cookie))
            .or_else(|| name("$arg_").map(HashBy::Query)),
    }
}

/// `expires=` of a sticky cookie in seconds: digits and one unit.
/// Anything else (`max`, `1h 30m`): until the browser is closed.
fn seconds(t: &str) -> Option<u64> {
    let digits = t.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &t[digits.len()..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

/// `host` alone means port 80; `unix:` stays as it is.
fn address(a: &str) -> String {
    let has_port = if a.starts_with("unix:") {
        true
    } else if a.starts_with('[') {
        a.contains("]:")
    } else {
        a.matches(':').count() == 1
            && a.rsplit_once(':')
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    };
    if has_port {
        a.to_owned()
    } else {
        format!("{a}:80")
    }
}

/// What a `server` or `location` sets that its locations inherit (NGINX
/// replaces a list directive when a child sets it at all).
#[derive(Debug, Clone, Default)]
struct Ctx {
    root: Option<String>,
    index: Vec<String>,
    try_files: Vec<String>,
    request_headers: Option<Vec<(String, String)>>,
    response_headers: Option<Vec<(String, String)>>,
    allow: Option<Vec<String>>,
    /// Addresses refused before `allow` is looked at.
    deny: Vec<String>,
    compress: bool,
    /// `allow`/`deny` rules of this level, in order; a level with any
    /// replaces its parent's (as NGINX does).
    rules_here: Option<Vec<(bool, String)>>,
    /// Access rules this scope has that are not converted: the scope then
    /// answers this status instead of serving (fails closed).
    access_closed: Option<(u16, String)>,
    /// Same, for authentication and other protection, one slot per
    /// directive (`auth_basic`, `internal`, `auth_request`, `auth_jwt`,
    /// `limit_except`, `satisfy`, a refusing `if`, an unread `include`, a
    /// `listen` on one address): `auth_basic off` clears only its own.
    guards: BTreeMap<&'static str, (u16, String)>,
    /// NGINX takes the client's address from a header here (`real_ip`):
    /// a deny list would be compared with the proxy's.
    real_ip: bool,
    /// The server listens on loopback only: only local clients reached it.
    bind_only: Option<Vec<String>>,
    /// `limit_req_zone`s (the `http` level).
    zones: BTreeMap<String, Zone>,
    /// The `limit_req` in force: zone and burst.
    limit_req: Option<(String, u32)>,
    /// This level has its own `limit_req` (it replaces the parent's).
    limit_req_here: bool,
}

/// A `limit_req_zone`: `average` requests per `period` seconds, counted
/// per client address when `by_client`.
#[derive(Debug, Clone)]
struct Zone {
    by_client: bool,
    average: u32,
    period: u32,
}

/// `limit_req_zone <key> zone=<name>:<size> rate=<n>r/s|r/m`.
fn zone(s: &Directive) -> Option<(String, Zone)> {
    let key = s.args.first()?;
    let name = s
        .args
        .iter()
        .find_map(|a| a.strip_prefix("zone="))?
        .split(':')
        .next()?
        .to_owned();
    let rate = s.args.iter().find_map(|a| a.strip_prefix("rate="))?;
    let (n, period) = if let Some(n) = rate.strip_suffix("r/s") {
        (n, 1)
    } else {
        (rate.strip_suffix("r/m")?, 60)
    };
    let average: u32 = n
        .parse()
        .ok()
        .filter(|n| (1..=super::MAX_RATE).contains(n))?;
    Some((
        name,
        Zone {
            by_client: matches!(key.as_str(), "$binary_remote_addr" | "$remote_addr"),
            average,
            period,
        },
    ))
}

/// Loopback, as allow-list entries.
const LOOPBACK: [&str; 2] = ["127.0.0.0/8", "::1"];

/// What a location tells its server as a whole.
#[derive(Debug, Default)]
struct Effects {
    /// Path prefixes that answer a status: NGINX matched more than whole
    /// segments there (`location /admin` also covers `/admin.php`).
    close: Vec<(String, u16)>,
    /// Static routes answer 403: scripts were handed to a runner by a
    /// location that is not converted, so files must not be sent as source.
    close_static: bool,
    /// Every route answers 403 (redirects excepted): a restriction that
    /// could match any path was not converted.
    close_all: bool,
    /// A regular expression refused hidden files: static routes refuse
    /// them too; proxied ones would not.
    hidden_only: bool,
}

impl Ctx {
    /// For a nested level: inherits everything; its own rules start empty.
    fn child(&self) -> Self {
        Ctx {
            rules_here: None,
            limit_req_here: false,
            ..self.clone()
        }
    }

    fn closed(&self) -> Option<(u16, String)> {
        if let Some(c) = self.access_closed.as_ref().or(self.guards.values().next()) {
            return Some(c.clone());
        }
        if self.real_ip && !self.deny.is_empty() {
            return Some((
                403,
                format!(
                    "deny {} with real_ip (set the listener's trusted_proxies and the route's ip_denylist by hand)",
                    self.deny.join(" ")
                ),
            ));
        }
        // A level's own allow list replaces its parent's, but a server on
        // loopback only was never reachable from anywhere else.
        if let (Some(bind), Some(allow)) = (&self.bind_only, &self.allow)
            && !allow.iter().all(|a| bind.contains(a))
        {
            return Some((
                403,
                format!("allow {} on a loopback-only listen", allow.join(" ")),
            ));
        }
        None
    }

    /// Adds an `allow`/`deny` rule and recomputes this scope's access
    /// (first match wins; the default is to allow).
    fn rule(&mut self, allow: bool, who: &str) {
        let rules = self.rules_here.get_or_insert_with(Vec::new);
        rules.push((allow, who.to_owned()));
        let mut list = Vec::new();
        let mut denied = Vec::new();
        let mut closed = None;
        let mut open = false;
        for (allow, who) in rules.iter() {
            match (*allow, who.as_str()) {
                (true, "all") => {
                    open = true;
                    break;
                }
                (true, w) => list.push(w.to_owned()),
                (false, "all") => {
                    if list.is_empty() {
                        closed = Some((403, "deny all".to_owned()));
                    }
                    break;
                }
                // The gateway's deny list wins over its allow list, as a
                // rule that comes first does.
                (false, w) if list.is_empty() && ployrix_gateway_config::parse_cidr(w).is_ok() => {
                    denied.push(w.to_owned());
                }
                (false, w) => {
                    closed = Some((
                        403,
                        format!(
                            "deny {w} after an allow rule (an exception to a deny list is not converted)"
                        ),
                    ));
                    break;
                }
            }
        }
        self.access_closed = closed;
        self.deny = denied;
        self.allow = if open || list.is_empty() {
            // Nobody else reached a loopback listen, whatever its rules.
            self.bind_only.clone()
        } else {
            Some(list)
        };
    }

    /// The action, or the status this scope answers when its protection
    /// was not converted.
    fn guard(&self, action: Action, at: String, imp: &mut Import) -> Action {
        if matches!(
            action,
            Action::Redirect { .. } | Action::RedirectHttps(_) | Action::Respond(_)
        ) {
            // `return` runs before access checks in NGINX.
            return action;
        }
        match self.closed() {
            Some((status, why)) => {
                imp.skip(
                    at,
                    why,
                    &format!("protection not converted: the route answers {status} until you add it by hand"),
                );
                Action::Respond(status)
            }
            None => action,
        }
    }
}

/// The host part of a `listen` address; `None` for every address.
fn listen_host(a: &str) -> Option<&str> {
    if a.starts_with("unix:") {
        return Some(a);
    }
    let host = if let Some(rest) = a.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else if a.parse::<u16>().is_ok() {
        return None;
    } else {
        a.rsplit_once(':').map_or(a, |(h, _)| h)
    };
    match host {
        "*" | "0.0.0.0" | "::" | "" => None,
        h => Some(h),
    }
}

fn is_loopback(h: &str) -> bool {
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

fn server(d: &Directive, imp: &mut Import, top: &Ctx) {
    let body = d.block.as_deref().unwrap_or_default();
    let (mut plain, mut tls) = (false, false);
    let mut hosts = Vec::new();
    let mut ctx = top.child();
    let mut locations = Vec::new();
    let mut server_return = None;
    // Addresses the server listens on; `None`: every address.
    let mut binds: Vec<Option<String>> = Vec::new();
    for s in body {
        match s.name.as_str() {
            "listen" => {
                let ssl = s.args.iter().any(|a| a == "ssl");
                if ssl {
                    tls = true;
                } else {
                    plain = true;
                }
                if let Some(a) = s.args.first() {
                    binds.push(listen_host(a).map(str::to_owned));
                    let port = a.rsplit(':').next().unwrap_or(a);
                    if !matches!(port, "80" | "443") && !a.starts_with("unix:") {
                        imp.skip(
                            at(s),
                            text(s),
                            "port other than 80/443: served on the gateway's HTTP(S) listeners",
                        );
                    }
                }
            }
            "ssl" if s.args.first().is_some_and(|a| a == "on") => tls = true,
            "server_name" => {
                for n in &s.args {
                    if n == "_" || n.is_empty() {
                        imp.skip(at(s), n.clone(), "default server: add a catch-all route (*) by hand if wanted");
                    } else if n.starts_with('~') {
                        imp.skip(at(s), n.clone(), "regular-expression names are not converted");
                    } else if let Some(rest) = n.strip_prefix('.') {
                        hosts.push(rest.to_owned());
                        hosts.push(format!("*.{rest}"));
                    } else {
                        hosts.push(n.clone());
                    }
                }
            }
            "location" => locations.push(s),
            "return" => server_return = Some(s),
            "ssl_certificate" | "ssl_certificate_key" => imp.skip(
                at(s),
                text(s),
                "certificate files are not read: HTTPS uses ACME (or import the certificate in Certificates)",
            ),
            "include" => include(s, &mut ctx, imp, false),
            _ => context(s, &mut ctx, imp),
        }
    }
    // Listening on some addresses only limits who reached the server; the
    // gateway serves every address, so that limit becomes an allow list
    // (loopback) or closes the server (any other address).
    if !binds.is_empty() && binds.iter().all(Option::is_some) {
        let only: Vec<&str> = binds.iter().flatten().map(String::as_str).collect();
        if only.iter().all(|h| is_loopback(h)) {
            ctx.bind_only = Some(LOOPBACK.iter().map(|x| (*x).to_owned()).collect());
            // Also when something else closes the server: a location may
            // lift that (`auth_basic off`), but not the listen.
            if ctx.allow.is_none() {
                ctx.allow = ctx.bind_only.clone();
            }
        } else {
            let what = format!("listen {}", only.join(", "));
            imp.skip(
                at(d),
                what.clone(),
                "the server listens on these addresses only; the gateway serves every address, so it answers 403 until you add an allow list for the clients that reached it",
            );
            ctx.guards.insert("listen", (403, what));
        }
    }
    if !plain && !tls {
        plain = true;
    }
    let mut locs = Vec::new();
    if let Some(r) = server_return {
        if let Some(action) = ret(r, imp) {
            locs.push(Location {
                at: at(r),
                prefix: "/".into(),
                exact: false,
                methods: Vec::new(),
                action,
                mw: Mw::default(),
            });
        }
    } else {
        let mut fx = Effects::default();
        for l in &locations {
            location(l, &ctx, imp, &mut locs, &mut fx);
        }
        if !locs.iter().any(|l| l.prefix == "/" && !l.exact)
            && let Some(action) =
                static_action(&ctx).or_else(|| ctx.closed().map(|c| Action::Respond(c.0)))
        {
            let action = ctx.guard(action, at(d), imp);
            locs.push(Location {
                at: at(d),
                prefix: "/".into(),
                exact: false,
                methods: Vec::new(),
                action,
                mw: mw(&ctx),
            });
        }
        close(&mut locs, fx, at(d), imp);
    }
    if hosts.is_empty() || locs.is_empty() {
        if hosts.is_empty() && !locs.is_empty() {
            imp.skip(at(d), "server { … }", "has no host name to match");
        }
        return;
    }
    for (on, secure) in [(tls, true), (plain, false)] {
        if on {
            imp.add_site(Site {
                at: at(d),
                hosts: hosts.clone(),
                tls: secure,
                locations: locs.clone(),
            });
        }
    }
}

/// Applies what the locations said about the server as a whole.
fn close(locs: &mut Vec<Location>, fx: Effects, at: String, imp: &mut Import) {
    let refuses = |a: &Action| matches!(a, Action::Respond(s) if *s >= 400);
    for (prefix, status) in fx.close {
        match locs.iter_mut().find(|l| !l.exact && l.prefix == prefix) {
            Some(l) if !refuses(&l.action) => l.action = Action::Respond(status),
            Some(_) => {}
            None => locs.push(Location {
                at: at.clone(),
                prefix,
                exact: false,
                methods: Vec::new(),
                action: Action::Respond(status),
                mw: Mw::default(),
            }),
        }
    }
    let proxied = locs
        .iter()
        .any(|l| matches!(l.action, Action::Proxy { .. }));
    if fx.close_all || (fx.hidden_only && proxied) {
        if fx.hidden_only && !fx.close_all {
            imp.skip(
                at.clone(),
                "hidden files refused by a regular expression",
                "proxied paths would pass hidden files (.env, .git) to the backend: every route answers 403 until you add a rule by hand",
            );
        }
        for l in locs.iter_mut() {
            if !matches!(l.action, Action::Redirect { .. } | Action::RedirectHttps(_)) {
                l.action = Action::Respond(403);
            }
        }
        if !locs.iter().any(|l| l.prefix == "/" && !l.exact) {
            locs.push(Location {
                at,
                prefix: "/".into(),
                exact: false,
                methods: Vec::new(),
                action: Action::Respond(403),
                mw: Mw::default(),
            });
        }
    } else if fx.close_static {
        for l in locs.iter_mut() {
            if matches!(l.action, Action::Static { .. }) {
                l.action = Action::Respond(403);
            }
        }
    }
}

/// Settings a `server` or `location` passes to its locations.
fn context(s: &Directive, ctx: &mut Ctx, imp: &mut Import) {
    match s.name.as_str() {
        "root" => ctx.root = s.args.first().cloned(),
        "index" => ctx.index = s.args.clone(),
        "try_files" => ctx.try_files = s.args.clone(),
        "gzip" => ctx.compress = s.args.first().is_some_and(|a| a == "on"),
        "proxy_set_header" => {
            let list = ctx.request_headers.get_or_insert_with(Vec::new);
            match (s.args.first(), s.args.get(1)) {
                (Some(n), _) if OWN_HEADERS.contains(&n.to_ascii_lowercase().as_str()) => {
                    imp.default_applies(at(s), text(s));
                }
                (Some(n), Some(v)) if !v.contains('$') => list.push((n.clone(), v.clone())),
                _ => imp.skip(
                    at(s),
                    text(s),
                    "headers built from variables are not converted",
                ),
            }
        }
        "add_header" => {
            let list = ctx.response_headers.get_or_insert_with(Vec::new);
            match (s.args.first(), s.args.get(1)) {
                (Some(n), Some(v)) if !v.contains('$') => list.push((n.clone(), v.clone())),
                _ => imp.skip(
                    at(s),
                    text(s),
                    "headers built from variables are not converted",
                ),
            }
        }
        "set_real_ip_from" | "real_ip_header" => {
            ctx.real_ip = true;
            imp.skip(
                at(s),
                text(s),
                "not converted: set the listener's trusted_proxies by hand",
            );
        }
        "allow" | "deny" => {
            if let Some(a) = s.args.first() {
                ctx.rule(s.name == "allow", a);
            }
        }
        "auth_basic" if off(s) => {
            ctx.guards.remove("auth_basic");
        }
        "auth_basic" => {
            ctx.guards.insert("auth_basic", (403, text(s)));
        }
        "auth_basic_user_file" => imp.skip(
            at(s),
            text(s),
            "password files are not read: add basic-auth users (bcrypt) by hand",
        ),
        "internal" => {
            ctx.guards.insert("internal", (404, "internal".into()));
        }
        "auth_request" if off(s) => {
            ctx.guards.remove("auth_request");
        }
        "auth_request" => {
            ctx.guards.insert("auth_request", (403, text(s)));
        }
        "auth_jwt" if off(s) => {
            ctx.guards.remove("auth_jwt");
        }
        "auth_jwt" => {
            ctx.guards.insert("auth_jwt", (403, text(s)));
        }
        "ssl_verify_client" if off(s) => {
            ctx.guards.remove("ssl_verify_client");
        }
        // Optional ones too: the application was told the outcome in a
        // header, which nobody would set now.
        "ssl_verify_client" => {
            ctx.guards.insert("ssl_verify_client", (403, text(s)));
        }
        "limit_except" => {
            ctx.guards.insert("limit_except", (403, text(s)));
        }
        "satisfy" if s.args.first().is_some_and(|a| a == "all") => {
            imp.default_applies(at(s), text(s));
        }
        "satisfy" => {
            ctx.guards.insert("satisfy", (403, text(s)));
        }
        "if" => {
            if scan(std::slice::from_ref(s)).0 {
                ctx.guards.insert("if", (403, text(s)));
                imp.skip(
                    at(s),
                    text(s),
                    "conditions are not converted and this one refused clients: the scope answers 403 until you add a rule by hand (for example a WAF or allow list)",
                );
            } else {
                imp.skip(at(s), text(s), "conditions are not converted");
            }
        }
        "limit_req_zone" => match zone(s) {
            Some((name, z)) => {
                ctx.zones.insert(name, z);
            }
            None => imp.skip(
                at(s),
                text(s),
                "not read (a zone with rate=<n>r/s or r/m is converted): the locations that use it answer 403",
            ),
        },
        "limit_req" => {
            if !ctx.limit_req_here {
                ctx.limit_req_here = true;
                ctx.limit_req = None;
                ctx.guards.remove("limit_req");
            }
            let name = s.args.iter().find_map(|a| a.strip_prefix("zone="));
            let burst = s
                .args
                .iter()
                .find_map(|a| a.strip_prefix("burst="))
                .map_or(Some(0), |b| b.parse::<u32>().ok());
            let z = name.and_then(|n| ctx.zones.get(n));
            let why = match (z, burst) {
                _ if ctx.limit_req.is_some() || ctx.guards.contains_key("limit_req") => {
                    Some("several limits on one location are not combined")
                }
                (None, _) => Some("its zone is not a limit_req_zone the assistant could read"),
                (Some(z), _) if !z.by_client => {
                    Some("only zones counted per client address ($binary_remote_addr) are converted")
                }
                (_, None) => Some("the burst is not a number"),
                _ => None,
            };
            match (why, name, burst) {
                (None, Some(n), Some(b)) => ctx.limit_req = Some((n.to_owned(), b)),
                _ => {
                    ctx.limit_req = None;
                    ctx.guards.insert("limit_req", (403, text(s)));
                    imp.skip(
                        at(s),
                        text(s),
                        &format!(
                            "{}: the scope answers 403 until you add the limit by hand",
                            why.unwrap_or("not converted")
                        ),
                    );
                }
            }
        }
        "limit_req_status" | "limit_req_log_level" => imp.skip(
            at(s),
            text(s),
            "the gateway answers 429 to requests over the limit",
        ),
        "limit_req_dry_run" => imp.skip(
            at(s),
            text(s),
            "a dry run only logged: the gateway enforces the limit",
        ),
        "client_max_body_size" => imp.skip(
            at(s),
            text(s),
            "the gateway's request size limit applies; set limits by hand if needed",
        ),
        "proxy_connect_timeout" | "proxy_read_timeout" | "proxy_send_timeout" => {
            imp.skip(at(s), text(s), "set the upstream's timeouts by hand")
        }
        "include" => include(s, ctx, imp, false),
        n if DEFAULTS.contains(&n) || n.starts_with("ssl_") || n.starts_with("gzip_") => {
            imp.default_applies(at(s), text(s));
        }
        _ => imp.skip(at(s), text(s), "not converted"),
    }
}

fn off(s: &Directive) -> bool {
    s.args.first().is_some_and(|a| a == "off")
}

/// Whether directives refuse some clients (access rules, authentication,
/// `internal`, a 4xx `return`) and whether they hand requests to a script
/// runner (FastCGI, uWSGI, SCGI); nested blocks included.
fn scan(block: &[Directive]) -> (bool, bool) {
    let (mut refuses, mut scripts) = (false, false);
    for d in block {
        match d.name.as_str() {
            "deny" | "allow" | "internal" | "limit_except" => refuses = true,
            "auth_basic" | "auth_request" | "auth_jwt" if !off(d) => refuses = true,
            "satisfy" if d.args.first().is_some_and(|a| a == "any") => refuses = true,
            "return" => {
                if d.args
                    .first()
                    .and_then(|c| c.parse::<u16>().ok())
                    .is_some_and(|c| c >= 400)
                {
                    refuses = true;
                }
            }
            "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" => scripts = true,
            _ => {}
        }
        if let Some(b) = &d.block {
            let (r, s) = scan(b);
            refuses |= r;
            scripts |= s;
        }
    }
    (refuses, scripts)
}

fn mw(ctx: &Ctx) -> Mw {
    Mw {
        request_headers: ctx
            .request_headers
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        response_headers: ctx
            .response_headers
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        allow: ctx.allow.clone().unwrap_or_default(),
        deny: ctx.deny.clone(),
        // `add_header` lines stay response headers.
        cors: None,
        compress: ctx.compress,
        basic_auth: Vec::new(),
        forward_auth: None,
        // `burst` requests wait (or, with `nodelay`, pass at once) on top
        // of the one the rate allows: the gateway's bucket holds them all.
        rate_limit: ctx.limit_req.as_ref().and_then(|(name, burst)| {
            let z = ctx.zones.get(name)?;
            Some(super::RateLimit {
                average: z.average,
                burst: burst.saturating_add(1).min(super::MAX_RATE),
                period_seconds: z.period,
                bucket: format!("zone {name}"),
            })
        }),
    }
}

/// `root` with `try_files … /index.html` (a single-page app) or plain files.
fn static_action(ctx: &Ctx) -> Option<Action> {
    let root = ctx.root.clone()?;
    let fallback = ctx
        .try_files
        .last()
        .filter(|l| l.starts_with('/') && !l.contains('$'))
        .cloned();
    Some(Action::Static {
        root,
        index: ctx.index.clone(),
        fallback,
    })
}

/// A regular-expression or named location: not converted. One that refuses
/// clients could match any path, so the server closes; one that hands
/// scripts to a runner closes the server's static routes, so sources are
/// never sent as files.
fn unconverted_location(l: &Directive, pattern: Option<&str>, imp: &mut Import, fx: &mut Effects) {
    let (refuses, scripts) = scan(l.block.as_deref().unwrap_or_default());
    let hidden = pattern.is_some_and(|p| {
        let p = p.trim_start_matches('^');
        p.starts_with("/\\.") || p.starts_with("\\/\\.")
    });
    if refuses && pattern.is_some() {
        if hidden {
            fx.hidden_only = true;
            imp.skip(
                at(l),
                text(l),
                "regular-expression locations are not converted; this one refuses hidden files, which static routes refuse too",
            );
        } else {
            fx.close_all = true;
            imp.skip(
                at(l),
                text(l),
                "a regular-expression location that refuses clients is not converted: every route of this server answers 403 until you add the restriction by hand",
            );
        }
    } else if scripts {
        fx.close_static = true;
        imp.skip(
            at(l),
            text(l),
            "hands scripts to a runner (for example PHP to FastCGI): this server's static routes answer 403 so sources are never sent as files; set the route up with an application preset",
        );
    } else if pattern.is_some() {
        imp.skip(
            at(l),
            text(l),
            "regular-expression locations are not converted",
        );
    } else {
        imp.skip(at(l), text(l), "named locations are not converted");
    }
}

fn location(
    l: &Directive,
    parent: &Ctx,
    imp: &mut Import,
    out: &mut Vec<Location>,
    fx: &mut Effects,
) {
    if !imp.spend() {
        return;
    }
    let (exact, path) = match l.args.as_slice() {
        [m, p] if m == "=" => (true, p.clone()),
        [m, p] if m == "^~" => (false, p.clone()),
        [m, p] if m == "~" || m == "~*" => {
            unconverted_location(l, Some(p), imp, fx);
            return;
        }
        [p] if p.starts_with('@') => {
            unconverted_location(l, None, imp, fx);
            return;
        }
        [p] => (false, p.clone()),
        _ => {
            imp.skip(at(l), text(l), "not converted");
            return;
        }
    };
    if !path.starts_with('/') {
        imp.skip(at(l), text(l), "not a path");
        return;
    }
    let mut ctx = parent.child();
    let mut action = None;
    let mut proxy = None;
    let mut nested = Vec::new();
    // A handler that is not converted: the path answers 503 rather than
    // falling back to the parent's route or to files.
    let mut unconverted = false;
    for s in l.block.as_deref().unwrap_or_default() {
        match s.name.as_str() {
            "return" => action = ret(s, imp),
            "proxy_pass" => proxy = Some(s),
            "location" => nested.push(s),
            "rewrite" => imp.skip(
                at(s),
                text(s),
                "rewrites are not converted (prefix rewrites come from proxy_pass)",
            ),
            "alias" => {
                unconverted = true;
                imp.skip(
                    at(s),
                    text(s),
                    "alias is not converted: the path answers 503 until you serve the folder with a static route by hand",
                );
            }
            "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" | "grpc_pass" | "memcached_pass" => {
                unconverted = true;
                imp.skip(
                    at(s),
                    text(s),
                    "the path answers 503 until you add a PHP or gRPC route by hand (an application preset sets PHP up)",
                );
            }
            _ => context(s, &mut ctx, imp),
        }
    }
    let prefix = if exact {
        path.clone()
    } else {
        prefix_of(&path)
    };
    let action = match (action, proxy) {
        (Some(a), _) => Some(a),
        (None, Some(p)) => Some(proxy_pass(p, &path, exact, imp).unwrap_or(Action::Respond(503))),
        (None, None) if unconverted => Some(Action::Respond(503)),
        // A location that only closes access (`deny all;`) still needs its
        // own route, or the parent's would serve its paths.
        (None, None) => static_action(&ctx).or_else(|| ctx.closed().map(|c| Action::Respond(c.0))),
    };
    if let Some(action) = action {
        let action = ctx.guard(action, at(l), imp);
        // NGINX prefixes match inside names (`/admin` covers `/admin.php`),
        // the gateway's whole segments: a restricted one closes its parent.
        let refuses = matches!(action, Action::Respond(s) if s >= 400);
        if !exact
            && path != "/"
            && !path.ends_with('/')
            && (refuses || ctx.allow.is_some() || !ctx.deny.is_empty())
        {
            let parent = match prefix.rsplit_once('/') {
                Some(("", _)) | None => "/".to_owned(),
                Some((dir, _)) => dir.to_owned(),
            };
            let status = match action {
                Action::Respond(s) if s >= 400 => s,
                _ => 403,
            };
            imp.skip(
                at(l),
                text(l),
                &format!(
                    "NGINX matches this prefix inside names too ({path} also covers {path}.php); the gateway matches whole path segments, so {parent} answers {status} until you write the location with a trailing slash or add routes by hand"
                ),
            );
            fx.close.push((parent, status));
        }
        out.push(Location {
            at: at(l),
            prefix,
            exact,
            methods: Vec::new(),
            action,
            mw: mw(&ctx),
        });
    } else {
        imp.skip(
            at(l),
            text(l),
            "has nothing the gateway can do (no proxy_pass, return or root)",
        );
    }
    for n in nested {
        let inside = n.args.last().is_some_and(|p| {
            p.starts_with(&path)
                || p.starts_with('@')
                || n.args.len() == 2 && n.args[0].starts_with('~')
        });
        if inside {
            location(n, &ctx, imp, out, fx);
        } else {
            imp.skip(
                at(n),
                text(n),
                "a nested location outside its parent's path is not converted",
            );
        }
    }
}

fn proxy_pass(p: &Directive, path: &str, exact: bool, imp: &mut Import) -> Option<Action> {
    let url = p.args.first()?;
    if url.contains('$') {
        imp.skip(
            at(p),
            text(p),
            "addresses built from variables are not converted",
        );
        return None;
    }
    let (rest, https) = match (url.strip_prefix("http://"), url.strip_prefix("https://")) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => {
            imp.skip(
                at(p),
                text(p),
                "only http:// and https:// backends are converted",
            );
            return None;
        }
    };
    let (host, uri) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    let group = if https {
        https_group(p, host, imp)?
    } else if imp.groups.iter().any(|g| g.name == host) {
        host.to_owned()
    } else if let Some(sock) = host.strip_prefix("unix:") {
        // `http://unix:/run/app.sock:/path`
        let (sock, _) = sock.split_once(':').unwrap_or((sock, ""));
        imp.group_for(vec![(format!("unix:{sock}"), 1)])
    } else {
        imp.group_for(vec![(address(host), 1)])
    };
    let rewrite = uri.map(|u| {
        if exact {
            u.to_owned()
        } else {
            let w = u.trim_end_matches('/');
            if w.is_empty() {
                "/".to_owned()
            } else {
                w.to_owned()
            }
        }
    });
    let rewrite = rewrite.filter(|w| exact || prefix_of(path) != *w);
    Some(Action::Proxy { group, rewrite })
}

/// The group behind `proxy_pass https://<host>`: `host`'s own `upstream`
/// block, its servers reached over TLS, or the one address.
fn https_group(p: &Directive, host: &str, imp: &mut Import) -> Option<String> {
    let block = imp.groups.iter().find(|g| g.name == host).cloned();
    let targets = match &block {
        Some(g) => g.targets.clone(),
        None => vec![(host.to_owned(), 1)],
    };
    if targets.iter().any(|(t, _)| t.starts_with("unix:")) {
        imp.skip(at(p), text(p), "TLS over a Unix socket is not converted");
        return None;
    }
    // NGINX checks nothing unless told to, so its owner may not know that
    // the certificate would not pass.
    imp.skip(
        at(p),
        text(p),
        "converted, and the gateway checks the application's certificate, which NGINX does only with proxy_ssl_verify on: for a private or self-signed one, set tls.ca, tls.pins or tls.server_name on the upstream, or its requests fail",
    );
    let targets = targets
        .into_iter()
        .map(|(t, weight)| (format!("https://{t}"), weight))
        .collect();
    Some(match block {
        Some(g) => imp.group_with(Group { targets, ..g }),
        None => imp.group_for(targets),
    })
}

fn ret(r: &Directive, imp: &mut Import) -> Option<Action> {
    let code: u16 = match r.args.first().and_then(|c| c.parse().ok()) {
        Some(c) => c,
        None => {
            imp.skip(
                at(r),
                text(r),
                "only return with a status code is converted",
            );
            return None;
        }
    };
    match (code, r.args.get(1)) {
        (301 | 302 | 307 | 308, Some(url)) => {
            let https_same = [
                "https://$host$request_uri",
                "https://$server_name$request_uri",
                "https://$http_host$request_uri",
            ];
            if https_same.contains(&url.as_str()) {
                return Some(Action::RedirectHttps(code));
            }
            let origin = url.strip_suffix("$request_uri").unwrap_or(url);
            let ok = (origin.starts_with("https://") || origin.starts_with("http://"))
                && !origin.contains('$')
                && origin.splitn(4, '/').nth(3).is_none();
            if ok && url.ends_with("$request_uri") {
                Some(Action::Redirect {
                    to: origin.trim_end_matches('/').to_owned(),
                    status: code,
                })
            } else {
                imp.skip(at(r), text(r), "only redirects to another origin with the same path ($request_uri) are converted");
                None
            }
        }
        (200..=599, None) => Some(Action::Respond(code)),
        (200..=599, Some(_)) => {
            imp.skip(
                at(r),
                text(r),
                "the answer's text is not kept: only the status is",
            );
            Some(Action::Respond(code))
        }
        _ => {
            imp.skip(at(r), text(r), "not converted");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = r#"
# A typical site.
upstream app_servers {
    least_conn;
    server 10.0.0.1:8080 weight=3;
    server 10.0.0.2:8080;
    server 10.0.0.3:8080 backup;
    keepalive 32;
}

server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name example.com;
    ssl_certificate /etc/ssl/example.crt;
    ssl_certificate_key /etc/ssl/example.key;
    gzip on;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://app_servers;
        proxy_set_header Host $host;
        proxy_set_header X-Env "prod";
    }
    location /api/ {
        proxy_pass http://127.0.0.1:9000/;
        allow 10.0.0.0/8;
        deny all;
    }
    location = /health { return 204; }
    location ~ \.php$ { fastcgi_pass unix:/run/php.sock; }
    if ($mobile) { set $x 1; }
}

server {
    listen 80;
    server_name static.example.com;
    root /var/www/app;
    index index.html;
    location / { try_files $uri $uri/ /index.html; }
    include proxy_params;
}

server {
    listen 80;
    server_name www.example.org;
    return 301 https://example.org$request_uri;
}
"#;

    #[test]
    fn parses_quotes_comments_and_reports_bad_syntax() {
        let t = parse("a 'b c' \"d;e\" ${f}g; # x\nb { c; }").expect("parse");
        assert_eq!(t[0].args, vec!["b c", "d;e", "${f}g"]);
        assert_eq!(t[1].block.as_ref().map(Vec::len), Some(1));
        assert!(parse("a { b; ").expect_err("open").contains("missing '}'"));
        assert!(parse("a b").expect_err("semi").contains("missing ';'"));
        assert!(parse("}").expect_err("close").contains("unexpected"));
        assert!(parse("'x").expect_err("quote").contains("unterminated"));
        let deep = "a {".repeat(40) + &"}".repeat(40);
        assert!(parse(&deep).expect_err("deep").contains("nested"));
    }

    #[test]
    fn reads_a_typical_configuration() {
        let imp = read(CONF).expect("read");
        let g = imp
            .groups
            .iter()
            .find(|g| g.name == "app_servers")
            .expect("group");
        assert_eq!(
            g.targets,
            vec![("10.0.0.1:8080".into(), 3), ("10.0.0.2:8080".into(), 1)]
        );
        assert_eq!(g.balancing, Some("least_connections"));
        assert_eq!(
            ["90", "2m", "1h", "3d", "max", "", "h", "1h30m"].map(seconds),
            [
                Some(90),
                Some(120),
                Some(3_600),
                Some(259_200),
                None,
                None,
                None,
                None
            ]
        );

        let tls = imp.sites.iter().find(|s| s.tls).expect("tls site");
        assert_eq!(tls.hosts, vec!["example.com"]);
        let root = tls
            .locations
            .iter()
            .find(|l| l.prefix == "/")
            .expect("root");
        assert_eq!(
            root.action,
            Action::Proxy {
                group: "app_servers".into(),
                rewrite: None
            }
        );
        assert_eq!(
            root.mw.request_headers.get("X-Env").map(String::as_str),
            Some("prod")
        );
        assert!(root.mw.compress);
        assert_eq!(
            root.mw
                .response_headers
                .get("Strict-Transport-Security")
                .map(String::as_str),
            Some("max-age=31536000")
        );
        let api = tls
            .locations
            .iter()
            .find(|l| l.prefix == "/api")
            .expect("api");
        assert!(matches!(&api.action, Action::Proxy { rewrite: Some(w), .. } if w == "/"));
        assert_eq!(api.mw.allow, vec!["10.0.0.0/8"]);
        let health = tls.locations.iter().find(|l| l.exact).expect("health");
        assert_eq!(health.action, Action::Respond(204));

        let redirect = imp
            .sites
            .iter()
            .find(|s| s.hosts.contains(&"www.example.com".to_owned()))
            .expect("redirect");
        assert_eq!(redirect.locations[0].action, Action::RedirectHttps(301));
        let st = imp
            .sites
            .iter()
            .find(|s| s.hosts == ["static.example.com"])
            .expect("static");
        assert_eq!(
            st.locations[0].action,
            Action::Static {
                root: "/var/www/app".into(),
                index: vec!["index.html".into()],
                fallback: Some("/index.html".into())
            }
        );
        let other = imp
            .sites
            .iter()
            .find(|s| s.hosts == ["www.example.org"])
            .expect("origin");
        assert_eq!(
            other.locations[0].action,
            Action::Redirect {
                to: "https://example.org".into(),
                status: 301
            }
        );

        let report: Vec<_> = imp
            .skipped
            .iter()
            .filter(|s| !s.harmless)
            .map(|s| s.what.as_str())
            .collect();
        for what in [
            "server 10.0.0.3:8080 backup",
            "location ~ \\.php$",
            "if ($mobile)",
            "ssl_certificate /etc/ssl/example.crt",
        ] {
            assert!(report.contains(&what), "{what} missing in {report:?}");
        }
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.harmless && s.what == "keepalive 32")
        );
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.harmless && s.what == "include proxy_params")
        );
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.harmless && s.what == "proxy_set_header Host $host")
        );
    }

    #[test]
    fn the_key_of_a_hash_is_taken_over_or_reported() {
        for (key, by) in [
            ("$remote_addr", Some(HashBy::Client)),
            ("$uri", Some(HashBy::Path)),
            ("$request_uri consistent", Some(HashBy::Uri)),
            ("$http_x_user_id", Some(HashBy::Header("x-user-id".into()))),
            ("$cookie_sid", Some(HashBy::Cookie("sid".into()))),
            ("$arg_id consistent", Some(HashBy::Query("id".into()))),
            ("$scheme$request_uri", None),
            ("$http_", None),
        ] {
            let imp = read(&format!(
                "upstream u {{ hash {key}; server a:80; server b:80; }}\nserver {{ server_name h.test; location / {{ proxy_pass http://u; }} }}"
            ))
            .expect("read");
            let g = &imp.groups[0];
            assert_eq!(g.balancing, Some("consistent_hash"), "{key}");
            assert_eq!(g.hash_by, by.clone().unwrap_or_default(), "{key}");
            assert_eq!(imp.skipped.is_empty(), by.is_some(), "{key}");
        }
    }

    #[test]
    fn plans_valid_configuration() {
        let doc = serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                          {"name": "tls", "address": "0.0.0.0:443", "protocol": "https"}],
            "acme": {"directory_url": "https://acme.test/dir", "agree_to_terms": true, "storage_dir": "/var/lib/gw/acme"},
            "upstreams": [], "routes": []
        });
        let p = super::super::plan(
            &doc,
            &super::super::Request {
                source: super::super::Source::Nginx,
                text: CONF.into(),
                tenant: Some("t".into()),
            },
        )
        .expect("plan");
        let bytes = serde_json::to_vec(&p.document).expect("json");
        if let Err(e) = ployrix_gateway_config::GatewayConfig::from_json(&bytes) {
            panic!("{e}\n{:#}", p.document);
        }
        assert!(
            p.report["routes"].as_u64().unwrap_or(0) >= 6,
            "{}",
            p.report
        );
        assert!(
            p.notes.iter().any(|n| n.starts_with(
                "https://example.com/api → upstream import-127-0-0-1-9000 (path rewritten to /)"
            )),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn access_rules_replace_per_level_and_unconverted_protection_fails_closed() {
        let imp = read(
            r#"
server {
    listen 80;
    server_name a.test;
    root /srv/a;
    allow 10.0.0.0/8;
    deny all;
    location /private/ { deny all; }
    location /lan/ { allow 192.168.0.0/16; deny all; }
    location /admin/ { auth_basic "staff"; auth_basic_user_file /etc/htpasswd; proxy_pass http://127.0.0.1:9000; }
    location /in/ { internal; }
    location /mixed/ { deny 10.1.0.0/16; allow all; }
    location /open/ { allow all; }
    location /most/ { deny 10.1.0.0/16; allow 10.0.0.0/8; deny all; }
    location /except/ { allow 10.1.2.3; deny 10.1.0.0/16; allow all; }
    location /unix/ { deny unix:; }
}
"#,
        )
        .expect("read");
        let locs = &imp.sites[0].locations;
        let get = |p: &str| {
            locs.iter()
                .find(|l| l.prefix == p)
                .unwrap_or_else(|| panic!("{p}: {locs:?}"))
        };
        assert!(matches!(get("/private").action, Action::Respond(403)));
        assert_eq!(
            get("/lan").mw.allow,
            vec!["192.168.0.0/16"],
            "replaces, not merges"
        );
        assert!(matches!(get("/lan").action, Action::Static { .. }));
        assert!(matches!(get("/admin").action, Action::Respond(403)));
        assert!(matches!(get("/in").action, Action::Respond(404)));
        for (p, deny, allow) in [
            ("/mixed", vec!["10.1.0.0/16"], vec![]),
            ("/most", vec!["10.1.0.0/16"], vec!["10.0.0.0/8"]),
        ] {
            assert_eq!(
                (&get(p).mw.deny, &get(p).mw.allow),
                (
                    &deny.iter().map(|s| (*s).to_owned()).collect(),
                    &allow.iter().map(|s: &&str| (*s).to_owned()).collect()
                ),
                "{p}"
            );
            assert!(matches!(get(p).action, Action::Static { .. }), "{p}");
        }
        assert!(matches!(get("/except").action, Action::Respond(403)));
        assert!(matches!(get("/unix").action, Action::Respond(403)));
        assert!(
            get("/open").mw.allow.is_empty()
                && matches!(get("/open").action, Action::Static { .. })
        );
        assert_eq!(get("/").mw.allow, vec!["10.0.0.0/8"]);
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.what.contains("auth_basic") && s.reason.contains("answers 403"))
        );
    }

    /// The routes of the first site, by prefix (exact ones by `=path`).
    fn routes(imp: &Import) -> BTreeMap<String, Action> {
        imp.sites[0]
            .locations
            .iter()
            .map(|l| {
                let key = if l.exact {
                    format!("={}", l.prefix)
                } else {
                    l.prefix.clone()
                };
                (key, l.action.clone())
            })
            .collect()
    }

    fn one(text: &str) -> Import {
        read(text).expect("read")
    }

    #[test]
    fn an_off_clears_only_its_own_protection() {
        let imp = one(
            r#"server { listen 80; server_name a.test; auth_basic "staff"; auth_basic_user_file /x;
                location /media/ { internal; auth_basic off; root /srv; }
                location / { auth_request off; proxy_pass http://127.0.0.1:9000; }
                location /api/ { limit_except GET { deny all; } auth_basic off; proxy_pass http://127.0.0.1:9000; } }"#,
        );
        let r = routes(&imp);
        assert_eq!(
            r["/media"],
            Action::Respond(404),
            "internal survives auth_basic off"
        );
        assert_eq!(
            r["/"],
            Action::Respond(403),
            "auth_basic survives auth_request off"
        );
        assert_eq!(
            r["/api"],
            Action::Respond(403),
            "limit_except survives auth_basic off"
        );
    }

    #[test]
    fn regex_locations_that_refuse_or_run_scripts_close_what_they_covered() {
        // PHP to FastCGI and a refused dump: nothing may be sent as a file.
        let imp = one(
            r#"server { listen 80; server_name s.test; root /var/www/html; index index.php;
                location ~ \.php$ { fastcgi_pass unix:/run/php.sock; }
                location ~* \.(sql|bak)$ { deny all; } }"#,
        );
        assert_eq!(routes(&imp)["/"], Action::Respond(403));
        // Scripts only: static routes close, nothing else.
        let imp = one(
            r#"server { listen 80; server_name s.test; root /var/www/html;
                location /api/ { proxy_pass http://127.0.0.1:9000; }
                location ~ \.php$ { fastcgi_pass unix:/run/php.sock; } }"#,
        );
        let r = routes(&imp);
        assert_eq!(r["/"], Action::Respond(403));
        assert!(matches!(r["/api"], Action::Proxy { .. }));
        // Hidden files refused: static routes refuse them anyway…
        let imp = one(
            r#"server { listen 80; server_name s.test; root /srv/site; location ~ /\.ht { deny all; } }"#,
        );
        assert!(matches!(routes(&imp)["/"], Action::Static { .. }));
        // …proxied ones would pass them on.
        let imp = one(
            r#"server { listen 80; server_name s.test; location / { proxy_pass http://127.0.0.1:9000; }
                location ~ /\.env { deny all; } }"#,
        );
        assert_eq!(routes(&imp)["/"], Action::Respond(403));
        // A regex that only sets headers changes nothing.
        let imp = one(
            r#"server { listen 80; server_name s.test; root /srv/site; location ~* \.(js|css)$ { expires 30d; } }"#,
        );
        assert!(matches!(routes(&imp)["/"], Action::Static { .. }));
    }

    #[test]
    fn a_restricted_prefix_without_a_slash_closes_its_parent() {
        let imp = one(
            r#"server { listen 80; server_name a.test; location / { proxy_pass http://127.0.0.1:9000; }
                location /admin { deny all; }
                location /files/private { auth_basic "x"; proxy_pass http://127.0.0.1:9000; }
                location /ok/ { deny all; } }"#,
        );
        let r = routes(&imp);
        assert_eq!(r["/"], Action::Respond(403), "/admin.php was covered too");
        assert_eq!(r["/files"], Action::Respond(403));
        assert_eq!(r["/ok"], Action::Respond(403));
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.reason.contains("whole path segments"))
        );
    }

    #[test]
    fn limit_req_becomes_a_rate_limit_or_fails_closed() {
        let imp = one(
            "limit_req_zone $binary_remote_addr zone=one:10m rate=5r/s;
             limit_req_zone $server_name zone=site:10m rate=100r/s;
             limit_req_zone $binary_remote_addr zone=slow:1m rate=30r/m;
             server { listen 80; server_name a.test;
               limit_req zone=one burst=10 nodelay;
               location / { proxy_pass http://10.0.0.1:80; }
               location /login/ { limit_req zone=slow; proxy_pass http://10.0.0.1:80; }
               location /site/ { limit_req zone=site; proxy_pass http://10.0.0.1:80; }
               location /two/ { limit_req zone=one; limit_req zone=slow; proxy_pass http://10.0.0.1:80; }
               location /none/ { limit_req zone=missing; proxy_pass http://10.0.0.1:80; }
             }",
        );
        let loc = |p: &str| {
            imp.sites[0]
                .locations
                .iter()
                .find(|l| l.prefix == p)
                .unwrap_or_else(|| panic!("{p}"))
                .clone()
        };
        let rl = |average, burst, period_seconds, zone: &str| super::super::RateLimit {
            average,
            burst,
            period_seconds,
            bucket: format!("zone {zone}"),
        };
        // Inherited from the server; `burst` waits on top of the rate's one.
        assert_eq!(loc("/").mw.rate_limit, Some(rl(5, 11, 1, "one")));
        // A level with its own limit_req replaces the parent's.
        assert_eq!(loc("/login").mw.rate_limit, Some(rl(30, 1, 60, "slow")));
        // Zones not counted per client, several limits, unknown zones: 403.
        for p in ["/site", "/two", "/none"] {
            assert_eq!(loc(p).action, Action::Respond(403), "{p}");
        }
        assert!(
            imp.skipped
                .iter()
                .any(|s| s.what.contains("zone=site") && s.reason.contains("per client address"))
        );
        // A zone that serves several routes is reported once planned.
        let doc = serde_json::json!({"version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]});
        let p = super::super::build(&doc, imp, Some("t")).expect("plan");
        let r = p.document["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .find(|r| r["path_prefix"].is_null())
            .expect("root");
        assert_eq!(
            r["middlewares"]["rate_limit"],
            serde_json::json!({"average": 5, "burst": 11, "period_seconds": 1})
        );
        let bytes = serde_json::to_vec(&p.document).expect("json");
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
        let shared = one("limit_req_zone $binary_remote_addr zone=one:10m rate=5r/s;
             server { listen 80; server_name a.test; limit_req zone=one;
               location /a/ { proxy_pass http://10.0.0.1:80; }
               location /b/ { proxy_pass http://10.0.0.1:80; } }");
        let p = super::super::build(&doc, shared, Some("t")).expect("plan");
        assert!(
            p.report["not_converted"]
                .to_string()
                .contains("rate limit zone one on 2 routes"),
            "{}",
            p.report
        );
    }

    #[test]
    fn http_level_rules_includes_ifs_and_listen_addresses_fail_closed() {
        let r = routes(&one(
            r#"http { allow 10.0.0.0/8; deny all; server { listen 80; server_name a.test; root /srv; } }"#,
        ));
        assert!(matches!(r["/"], Action::Static { .. }));
        let imp = one(
            r#"http { allow 10.0.0.0/8; deny all; server { listen 80; server_name a.test; root /srv; } }"#,
        );
        assert_eq!(imp.sites[0].locations[0].mw.allow, vec!["10.0.0.0/8"]);
        let r = routes(&one(
            r#"http { auth_basic "x"; server { listen 80; server_name a.test; root /srv; } }"#,
        ));
        assert_eq!(r["/"], Action::Respond(403));
        let r = routes(&one(
            r#"server { listen 80; server_name a.test; root /srv; include snippets/acl.conf; }"#,
        ));
        assert_eq!(
            r["/"],
            Action::Respond(403),
            "an unread include may hold rules"
        );
        let r = routes(&one(
            r#"server { listen 80; server_name a.test; root /srv; if ($bad) { return 403; } }"#,
        ));
        assert_eq!(r["/"], Action::Respond(403));
        let imp = one(r#"server { listen 127.0.0.1:80; server_name a.test; root /srv; }"#);
        assert_eq!(imp.sites[0].locations[0].mw.allow, LOOPBACK.to_vec());
        let r = routes(&one(
            r#"server { listen 127.0.0.1:80; server_name a.test; root /srv; location /lan/ { allow 10.0.0.0/8; } }"#,
        ));
        assert_eq!(
            r["/lan"],
            Action::Respond(403),
            "an allow list cannot widen a loopback listen"
        );
        for (verify, code) in [("on", 403), ("optional", 403), ("off", 0)] {
            let r = routes(&one(&format!(
                "server {{ listen 443 ssl; server_name a.test; root /srv; ssl_client_certificate /ca.pem; ssl_verify_client {verify}; }}"
            )));
            assert_eq!(r["/"] == Action::Respond(403), code == 403, "{verify}");
        }
        for guard in ["auth_basic", "auth_request"] {
            let imp = one(&format!(
                "server {{ listen 127.0.0.1:80; server_name a.test; root /srv; {guard} x; location /pub/ {{ {guard} off; }} }}"
            ));
            let open = imp.sites[0]
                .locations
                .iter()
                .find(|l| l.prefix.starts_with("/pub"))
                .expect("location");
            assert_eq!(open.mw.allow, LOOPBACK.to_vec(), "{guard}");
        }
        for rules in [
            "deny 10.0.0.0/8;",
            "allow all;",
            "deny 10.0.0.0/8; allow all;",
        ] {
            let imp = one(&format!(
                "server {{ listen 127.0.0.1:80; server_name a.test; root /srv; location /x/ {{ {rules} }} }}"
            ));
            for l in &imp.sites[0].locations {
                assert_eq!(l.mw.allow, LOOPBACK.to_vec(), "{rules} {}", l.prefix);
            }
        }
        for doc in [
            "http { set_real_ip_from 10.0.0.0/8; server { listen 80; server_name a.test; root /srv; deny 203.0.113.0/24; } }",
            "server { listen 80; server_name a.test; root /srv; deny 203.0.113.0/24; real_ip_header X-Forwarded-For; }",
        ] {
            assert_eq!(routes(&one(doc))["/"], Action::Respond(403), "{doc}");
        }
        let r = routes(&one(
            r#"server { listen 10.0.0.5:80; server_name a.test; root /srv; }"#,
        ));
        assert_eq!(r["/"], Action::Respond(403));
        let imp =
            one(r#"server { listen 80; listen 127.0.0.1:8080; server_name a.test; root /srv; }"#);
        assert!(
            imp.sites[0].locations[0].mw.allow.is_empty(),
            "one public listen: public"
        );
    }

    #[test]
    fn https_backends_are_reached_over_tls_and_the_check_is_reported() {
        let imp = one(
            r#"upstream app { least_conn; server 10.0.0.1:8443 weight=2; server app2.internal:443; }
               server { listen 80; server_name a.test;
                location / { proxy_pass https://app; }
                location /plain/ { proxy_pass http://app; }
                location /one/ { proxy_pass https://10.0.0.9/x; } }"#,
        );
        let group = |prefix: &str| {
            let l = imp.sites[0].locations.iter().find(|l| l.prefix == prefix);
            let Some(Action::Proxy { group, .. }) = l.map(|l| &l.action) else {
                panic!("{prefix} is not proxied");
            };
            imp.groups.iter().find(|g| &g.name == group).expect("group")
        };
        let app = group("/");
        assert_eq!(app.balancing, Some("least_connections"));
        assert_eq!(
            app.targets,
            [
                ("https://10.0.0.1:8443".to_owned(), 2),
                ("https://app2.internal:443".to_owned(), 1)
            ]
        );
        assert_eq!(group("/plain").targets[0].0, "10.0.0.1:8443");
        assert_eq!(group("/one").targets[0].0, "https://10.0.0.9");
        let told = imp
            .skipped
            .iter()
            .filter(|s| s.reason.contains("proxy_ssl_verify"));
        assert_eq!(told.count(), 2);
    }

    /// One address with and without TLS is two backends, whichever comes
    /// first, and the same one twice is one.
    #[test]
    fn the_same_address_with_and_without_tls_stays_apart() {
        for (a, b) in [("http", "https"), ("https", "http")] {
            for host in ["app.internal", "10.0.0.9:8443"] {
                let imp = one(&format!(
                    "server {{ listen 80; server_name a.test;
                      location /1/ {{ proxy_pass {a}://{host}; }}
                      location /2/ {{ proxy_pass {b}://{host}; }}
                      location /3/ {{ proxy_pass {a}://{host}; }} }}"
                ));
                let target = |prefix: &str| {
                    let l = imp.sites[0].locations.iter().find(|l| l.prefix == prefix);
                    let Some(Action::Proxy { group, .. }) = l.map(|l| &l.action) else {
                        panic!("{prefix} is not proxied");
                    };
                    let g = imp.groups.iter().find(|g| &g.name == group).expect("group");
                    g.targets[0].0.clone()
                };
                let of = |scheme: &str| match (scheme, host.contains(':')) {
                    ("https", _) => format!("https://{host}"),
                    (_, true) => host.to_owned(),
                    (_, false) => format!("{host}:80"),
                };
                assert_eq!(target("/1"), of(a), "{a} {host}");
                assert_eq!(target("/2"), of(b), "{b} {host}");
                assert_eq!(target("/3"), of(a), "{a} {host}");
                assert_eq!(imp.groups.len(), 2);
            }
        }
    }

    #[test]
    fn unconverted_handlers_answer_503_instead_of_falling_through() {
        let r = routes(&one(r#"server { listen 80; server_name a.test; root /srv;
                location /app/ { fastcgi_pass unix:/run/php.sock; }
                location /files/ { alias /srv/private/; }
                location /sock/ { proxy_pass https://unix:/run/app.sock; }
                location /ws/ { proxy_pass ws://10.0.0.1; } }"#));
        for p in ["/app", "/files", "/sock", "/ws"] {
            assert_eq!(r[p], Action::Respond(503), "{p}");
        }
    }

    #[test]
    fn nested_locations_are_converted_with_what_they_inherit() {
        let r = routes(&one(r#"server { listen 80; server_name a.test;
                location /api/ { auth_basic "x"; proxy_pass http://127.0.0.1:9000;
                    location /api/public/ { auth_basic off; proxy_pass http://127.0.0.1:9000; }
                    location /api/admin/ { proxy_pass http://127.0.0.1:9000; } } }"#));
        assert_eq!(r["/api"], Action::Respond(403));
        assert!(matches!(r["/api/public"], Action::Proxy { .. }));
        assert_eq!(r["/api/admin"], Action::Respond(403));
    }

    #[test]
    fn many_backends_and_proxies_are_converted_or_refused_quickly() {
        // Inline backends that share their first address get numbered
        // names; that must not scan the list for each one.
        let mut text = String::from("server { listen 80; server_name a.test;\n");
        for i in 0..3000 {
            text.push_str(&format!(
                "location /p{i}/ {{ proxy_pass http://10.0.0.1:{}; }}\n",
                1000 + i
            ));
        }
        text.push('}');
        assert!(text.len() < super::super::MAX_TEXT);
        let t = std::time::Instant::now();
        let r = read(&text);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            t.elapsed()
        );
        let imp = r.expect("read");
        assert!(imp.groups.len() >= 1000, "{}", imp.groups.len());
    }
}
