//! NGINX configuration: `server` blocks (inside `http` or alone, as in
//! `conf.d` files), their `location`s and the `upstream`s they use.
//! `include` is reported, never followed.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::conditions::{
    Came, Maps, condition, lower_names, only_variables, same, to_itself, told_apart,
};
use super::{Action, Group, Import, Listener, Location, Mw, Site, prefix_of, within};
use ployrix_gateway_config::HashBy;

const MAX_DEPTH: usize = 16;
const MAX_DIRECTIVES: usize = 50_000;
/// Most steps to hold names against the addresses where others listen: about
/// three for each name and address.
const MAX_PAIRS: usize = 600_000;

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

/// What stands between words.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Adds `c` to `word`, and with a backslash what follows it: that ends no
/// word, whatever it is.
fn add(word: &mut String, c: char, rest: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    word.push(c);
    if c == '\\' {
        word.extend(rest.next());
    }
}

/// A word as it counts. A backslash is gone before a quote mark and before
/// another one, `\t`, `\r` and `\n` are a tab and the ends of a line; before
/// anything else it stays, as in `\d`.
fn unescaped(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut it = word.chars();
    while let Some(c) = it.next() {
        match (c, (c == '\\').then(|| it.next()).flatten()) {
            ('\\', Some(c @ ('"' | '\'' | '\\'))) => out.push(c),
            ('\\', Some('t')) => out.push('\t'),
            ('\\', Some('r')) => out.push('\r'),
            ('\\', Some('n')) => out.push('\n'),
            (_, next) => {
                out.push(c);
                out.extend(next);
            }
        }
    }
    out
}

/// Words and what is between them, as NGINX tells them apart.
fn tokens(text: &str) -> Result<Vec<(Tok, usize)>, String> {
    let mut out = Vec::new();
    let mut line = 1;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\n' => line += 1,
            c if space(c) => {}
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
            _ => {
                let mut w = String::new();
                if matches!(c, '"' | '\'') {
                    loop {
                        match it.next() {
                            None => return Err(format!("line {line}: unterminated quote")),
                            Some(n) if n == c => break,
                            Some(n) => add(&mut w, n, &mut it),
                        }
                    }
                } else {
                    let (mut last, mut variable) = (Some(c), false);
                    while let Some(c) = last {
                        add(&mut w, c, &mut it);
                        // `${var}` keeps its braces.
                        variable = c == '$' || variable && c == '{';
                        let ends = |n: char| space(n) || n == ';' || n == '{' && !variable;
                        last = it.next_if(|n| !ends(*n));
                    }
                }
                out.push((Tok::Word(unescaped(&w)), line));
                line += w.matches('\n').count();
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

/// Parts the modifier of a `location` from its path: NGINX takes `~^/a` and
/// `=/a` for `~ ^/a` and `= /a`.
fn part_modifier(args: &mut Vec<String>) {
    let [path] = args.as_slice() else { return };
    let parted = |m: &&str| Some(((*m).to_owned(), path.strip_prefix(m)?.to_owned()));
    if let Some((modifier, path)) = ["=", "^~", "~*", "~"].iter().find_map(parted) {
        *args = vec![modifier, path];
    }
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
                            if name == "location" {
                                part_modifier(&mut args);
                            }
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

/// Directives of NGINX and of modules met often that by themselves refuse
/// nobody. Any other may be what protects a scope (`auth_ldap`,
/// `access_by_lua_file`, `modsecurity`), so one that is not here closes it.
fn refuses_nobody(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "absolute_redirect",
        "acme_certificate",
        "acme_issuer",
        "acme_shared_zone",
        "add_after_body",
        "add_before_body",
        "add_trailer",
        "add_trailer_inherit",
        "addition_types",
        "alias",
        "allow",
        "ancient_browser",
        "ancient_browser_value",
        "api",
        "auth_basic_user_file",
        "auth_delay",
        "auth_jwt_claim_set",
        "auth_jwt_header_set",
        "auth_jwt_key_cache",
        "auth_jwt_key_file",
        "auth_jwt_key_request",
        "auth_jwt_leeway",
        "auth_jwt_type",
        "auth_request_set",
        "break",
        "chunked_transfer_encoding",
        "connection_pool_size",
        "create_full_put_path",
        "daemon",
        "directio",
        "directio_alignment",
        "disable_symlinks",
        "early_hints",
        "empty_gif",
        "env",
        "error_page",
        "etag",
        "expires",
        "flv",
        "geo",
        "gunzip",
        "hash",
        "if_modified_since",
        "ignore_invalid_headers",
        "index",
        "load_module",
        "location",
        "map",
        "max_ranges",
        "merge_slashes",
        "min_delete_depth",
        "modern_browser",
        "modern_browser_value",
        "output_buffers",
        "override_charset",
        "pcre_jit",
        "port_in_redirect",
        "postpone_output",
        "random_index",
        "read_ahead",
        "recursive_error_pages",
        "referer_hash_bucket_size",
        "referer_hash_max_size",
        "request_pool_size",
        "reset_timedout_connection",
        "return",
        "rewrite",
        "rewrite_log",
        "root",
        "secure_link",
        "secure_link_md5",
        "secure_link_secret",
        "send_lowat",
        "send_timeout",
        "server",
        "server_name",
        "server_name_in_redirect",
        "server_names_hash_max_size",
        "set",
        "set_real_ip_from",
        "slice",
        "source_charset",
        "split_clients",
        "status_zone",
        "stub_status",
        "subrequest_output_buffer_size",
        "timer_resolution",
        "try_files",
        "underscores_in_headers",
        "uninitialized_variable_warn",
        "upstream",
        "valid_referers",
        "working_directory",
    ];
    // Each a module, or a family of settings, as a whole.
    const FAMILIES: &[&str] = &[
        "add_header",
        "aio",
        "autoindex",
        "brotli",
        "charset",
        "client_",
        "dav_",
        "fancyindex",
        "fastcgi_",
        "geoip",
        "grpc_",
        "gzip",
        "http2_",
        "http3",
        "image_filter",
        "js_",
        "keepalive_",
        "keyval",
        "large_client_header_",
        "limit_conn",
        "limit_rate",
        "limit_req",
        "lingering_",
        "log_",
        "lua_",
        "map_hash_",
        "memcached_",
        "min_",
        "mirror",
        "more_",
        "mp4",
        "msie_",
        "open_file_cache",
        "open_log_file_cache",
        "opentelemetry",
        "opentracing",
        "otel_",
        "perl_",
        "proxy_",
        "quic_",
        "real_ip_",
        "scgi_",
        "sendfile_",
        "ssi",
        "sub_filter",
        "subs_filter",
        "tcp_",
        "types_",
        "userid",
        "uwsgi_",
        "variables_hash_",
        "vhost_traffic_status",
        "worker_",
        "xml_entities",
        "xslt_",
        "zstd",
    ];
    // Lua that runs when nobody has been let in or refused yet, or after.
    const LUA: &[&str] = &[
        "init_by_lua",
        "init_worker_by_lua",
        "exit_worker_by_lua",
        "set_by_lua",
        "header_filter_by_lua",
        "body_filter_by_lua",
        "log_by_lua",
        "balancer_by_lua",
    ];
    // `js_access`, or a handler of its own, which may refuse.
    if name == "js_access" || handler(name) {
        return false;
    }
    NAMES.contains(&name)
        || DEFAULTS.contains(&name)
        || name.starts_with("ssl_")
        || FAMILIES.iter().any(|f| name.starts_with(f))
        || LUA.iter().any(|f| name.starts_with(f))
}

/// Directives that answer the request and are not converted, those that
/// hand it to a script runner aside.
fn handler(name: &str) -> bool {
    (name.ends_with("_pass") && name != "proxy_pass" && !runs_scripts(name))
        || name.starts_with("content_by_lua")
        || matches!(name, "js_content" | "perl")
}

fn runs_scripts(name: &str) -> bool {
    matches!(name, "fastcgi_pass" | "uwsgi_pass" | "scgi_pass")
}

pub fn read(text: &str) -> Result<super::Import, String> {
    let mut tree = parse(text)?;
    lower_names(&mut tree);
    let mut imp = Import::default();
    let mut servers = Vec::new();
    // What the `http` level sets, inherited by every server (access rules
    // and protection included, as in NGINX).
    let (mut top, mut maps) = (Ctx::default(), Maps::default());
    let whole = tree.iter().any(|d| d.name == "http" && d.block.is_some());
    walk_top(&tree, whole, &mut imp, &mut servers, &mut top, &mut maps);
    maps.follow_scripts();
    let streams = tree.iter().any(|d| d.name == "stream" && d.block.is_some());
    if servers.is_empty() && !streams {
        return Err(no_server(&tree));
    }
    let inside = tree.iter().find(|d| d.name == "http");
    let level = inside.and_then(|d| d.block.as_deref()).unwrap_or(&tree);
    let http = Http {
        level,
        tls: servers.iter().flat_map(|s| tls_sockets(s, level)).collect(),
        both: servers.iter().flat_map(both_families).collect(),
        top,
        maps,
    };
    let mut sites = Vec::new();
    let mut seen = HashMap::new();
    for (n, s) in servers.iter().enumerate() {
        // Names this server has by each way to reach it.
        let mut kept = HashMap::new();
        for (listener, mut site) in server(s, &mut imp, &http) {
            let on = (listener, site.tls);
            let kept = (kept.entry(on)).or_insert_with(|| names_kept(s, &on, &mut seen));
            let (hosts, gone): (Vec<_>, Vec<_>) =
                (site.hosts.into_iter()).partition(|h| kept.contains(h));
            site.hosts = hosts;
            if !gone.is_empty() {
                imp.skip(
                    site.at.clone(),
                    gone.join(", "),
                    "NGINX ignores a name with a dot before it (.example.com) when an earlier server has one of the two names it stands for, and example.com in every server after that: not converted",
                );
            }
            sites.push((n, listener, site));
        }
        if imp.exhausted() {
            return Err(super::too_much_work());
        }
    }
    refused_elsewhere(&servers, &sites, &http, &mut imp);
    // `*.example.com` is about `a.b.example.com` too.
    imp.add_servers(sites, true);
    Ok(imp)
}

/// What holds for every server.
struct Http<'a> {
    level: &'a [Directive],
    /// Addresses and ports that speak TLS.
    tls: HashSet<(&'a str, &'a str)>,
    /// Ports where `[::]` is for IPv4 too.
    both: HashSet<&'a str>,
    top: Ctx,
    maps: Maps,
}

/// The servers that listen on one address and port, by their numbers.
struct Here {
    all: BTreeSet<usize>,
    /// The one for names that none of them has: the first, or the first that
    /// says so.
    rest: usize,
    says_so: bool,
}

/// Names of others, by the server that may answer for them on some address,
/// whether that is by TLS, and the port.
type Strangers<'a, 'n> = BTreeMap<(usize, bool, &'a str), BTreeSet<&'n str>>;

/// The servers by address and port, and by name.
#[derive(Default)]
struct Places<'a> {
    /// By port and address.
    sockets: BTreeMap<(&'a str, &'a str), Here>,
    names: HashMap<String, BTreeSet<usize>>,
}

impl<'a> Places<'a> {
    fn of(servers: &'a [Directive]) -> Self {
        let mut places = Self::default();
        for (n, s) in servers.iter().enumerate() {
            let lines = |name: &'static str| {
                let of = s.block.iter().flatten().filter(move |d| d.name == name);
                of.map(|d| d.args.as_slice())
            };
            if lines("listen").next().is_none() {
                places.listens(n, ("*", "80"), false);
            }
            for a in lines("listen").filter(|a| !a.iter().any(|a| a == "quic")) {
                if let Some(first) = a.first() {
                    let says_so = |a: &String| matches!(a.as_str(), "default_server" | "default");
                    let says_so = a.iter().any(says_so);
                    places.listens(n, socket(first), says_so);
                }
            }
            for name in lines("server_name").flatten().flat_map(|n| names_of(n)) {
                let name = super::plain_host(&name);
                places.names.entry(name).or_default().insert(n);
            }
        }
        places
    }

    fn listens(&mut self, n: usize, (host, port): (&'a str, &'a str), says_so: bool) {
        let here = self.sockets.entry((port, host)).or_insert_with(|| Here {
            all: BTreeSet::new(),
            rest: n,
            says_so: false,
        });
        here.all.insert(n);
        if says_so && !here.says_so {
            (here.rest, here.says_so) = (n, true);
        }
    }

    /// The names that others may answer for on some address. `served` has
    /// those that visitors get something for, by their server and whether
    /// that is by TLS. Nothing when it takes more than [`MAX_PAIRS`].
    fn strangers<'n>(
        &self,
        served: &'n HashMap<(usize, bool), Vec<String>>,
        tls: &HashSet<(&str, &str)>,
    ) -> Option<Strangers<'a, 'n>> {
        let mut kin: HashMap<&str, Kin<'_>> = HashMap::new();
        let mut asked = Strangers::new();
        let mut left = MAX_PAIRS;
        for (&(port, host), here) in &self.sockets {
            // Only programs on this machine come by a loopback address.
            if host.starts_with("unix:") || is_loopback(host) {
                continue;
            }
            let https = tls.contains(&(host, port));
            // Those that listen on every address of IPv4 or IPv6, and what
            // they serve that visitors of this one do not get from them.
            let wide = ["*", "::"].map(|host| self.sockets.get(&(port, host)));
            let mut seen = HashSet::new();
            for n in wide.iter().flatten().flat_map(|w| &w.all) {
                left = left.checked_sub(1)?;
                if here.all.contains(n) {
                    continue;
                }
                for name in served.get(&(*n, https)).into_iter().flatten() {
                    left = left.checked_sub(1)?;
                    if !seen.insert(name) {
                        continue;
                    }
                    let kin = kin.entry(name).or_insert_with(|| self.kin(name));
                    left = left.checked_sub(kin.steps(here))?;
                    if let Some(other) = kin.stranger(here) {
                        (asked.entry((other, https, port)).or_default()).insert(name.as_str());
                    }
                }
            }
        }
        Some(asked)
    }

    fn kin(&self, name: &str) -> Kin<'_> {
        let mut above = Vec::new();
        let mut rest = name;
        while let Some((_, parent)) = rest.split_once('.') {
            above.extend(self.names.get(&format!("*.{parent}")));
            rest = parent;
        }
        Kin {
            own: self.names.get(name),
            above,
        }
    }
}

/// The servers that have a name as their own, and those that have a wildcard
/// it is under, the closest first.
struct Kin<'a> {
    own: Option<&'a BTreeSet<usize>>,
    above: Vec<&'a BTreeSet<usize>>,
}

impl Kin<'_> {
    /// Who answers `here` for the name when no server there has it as its
    /// own: the one of a wildcard, or the one for all others.
    fn stranger(&self, here: &Here) -> Option<usize> {
        // The first server that has it and listens here.
        let of = |having: &&BTreeSet<usize>| {
            let (few, many) = match having.len() <= here.all.len() {
                true => (*having, &here.all),
                false => (&here.all, *having),
            };
            few.iter().copied().find(|n| many.contains(n))
        };
        if self.own.as_ref().and_then(of).is_some() {
            return None;
        }
        Some(self.above.iter().find_map(of).unwrap_or(here.rest))
    }

    /// What [`Self::stranger`] costs there, in steps.
    fn steps(&self, here: &Here) -> usize {
        let of = |having: &&BTreeSet<usize>| 1 + having.len().min(here.all.len()) / 8;
        (self.own.iter().chain(&self.above)).map(of).sum()
    }
}

/// Says which names the source refuses on some address. NGINX goes by the
/// address first: where a name's own server does not listen, another one
/// answers. The gateway serves a name on every address. Where that server
/// lets visitors in, they had its site there, which is no refusal.
fn refused_elsewhere(
    servers: &[Directive],
    sites: &[(usize, Listener, Site)],
    http: &Http<'_>,
    imp: &mut Import,
) {
    let serves = |l: &Location| match l.action {
        Action::Proxy { .. } | Action::Static { .. } => true,
        Action::Respond(status) => status < 400,
        Action::RedirectHttps(_) | Action::Redirect { .. } => false,
    };
    // The names whose server lets visitors in, by its number and scheme.
    let mut served: HashMap<(usize, bool), Vec<String>> = HashMap::new();
    for (n, _, s) in sites {
        if s.locations.iter().any(serves) {
            let names = s.hosts.iter().map(|h| super::plain_host(h));
            let names = names.filter(|h| super::valid_host(h));
            served.entry((*n, s.tls)).or_default().extend(names);
        }
    }
    let places = Places::of(servers);
    let Some(asked) = places.strangers(&served, &http.tls) else {
        imp.skip(
            "http",
            "listen",
            "too many names and addresses to hold against each other: a name whose server does not listen on every address may be refused on another one. The gateway serves a name on every address alike",
        );
        return;
    };
    let mut refused: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    // Reading these once more takes nothing from the import: with no steps
    // left, the rest is named too.
    let mut work = imp.work;
    for ((n, https, port), names) in asked {
        let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
        let body = servers[n].block.as_deref().unwrap_or_default();
        let door = Door {
            only: Vec::new(),
            shut: https && switched_on("ssl_reject_handshake", body, http.level),
        };
        let came = Came {
            https,
            port: Some(port),
        };
        // What there is to say of its lines is said where it is converted.
        let mut trial = Import {
            work,
            ..Import::default()
        };
        let of = refused.entry(n).or_default();
        for (kind, lines) in told_apart(body, &names, came, &http.maps, &mut trial) {
            let locations = converted(&servers[n], &lines, &door, &http.top, &mut trial);
            if !locations.iter().any(Location::lets_in) {
                of.extend(kind.hosts);
            }
        }
        if trial.exhausted() {
            of.extend(names);
        }
        work = trial.work;
    }
    refused.retain(|_, names| !names.is_empty());
    for (n, names) in refused {
        let names: Vec<String> = names.into_iter().collect();
        imp.skip(
            at(&servers[n]),
            names.join(", "),
            "the server of these names does not listen on every address, and where it does not, this one refuses or redirects who asks for them. The gateway serves a name on every address alike",
        );
    }
}

/// The names that a word of `server_name` stands for.
fn names_of(n: &str) -> Vec<String> {
    match n.strip_prefix('.') {
        Some(rest) => vec![rest.to_owned(), format!("*.{rest}")],
        None => vec![n.to_owned()],
    }
}

/// The host names NGINX gives this server. `.x` is one entry for `x` and
/// `*.x`: with either `seen` on the same port, it counts for neither. After
/// `*.x` it still takes `x` from later servers, so nobody has it (`false`).
fn names_kept<K: Clone + Eq + std::hash::Hash>(
    server: &Directive,
    on: &K,
    seen: &mut HashMap<(K, String), bool>,
) -> HashSet<String> {
    let mut kept = HashSet::new();
    let body = server.block.iter().flatten();
    for n in (body.filter(|s| s.name == "server_name")).flat_map(|s| &s.args) {
        let names = names_of(n);
        let keys = (names.iter()).map(|h| (on.clone(), super::plain_host(h)));
        if names.len() == 2 && keys.clone().any(|k| seen.contains_key(&k)) {
            for k in keys.take(1) {
                seen.entry(k).or_insert(false);
            }
            continue;
        }
        if keys.clone().any(|k| seen.get(&k) == Some(&false)) {
            continue;
        }
        seen.extend(keys.map(|k| (k, true)));
        kept.extend(names);
    }
    kept
}

pub(super) fn at(d: &Directive) -> String {
    format!("line {}", d.line)
}

/// A directive as the report names it, which ends up in logs and in a
/// browser: `…` stands for what can be a secret, such as the value of a
/// header, of a variable or of a condition.
pub(super) fn text(d: &Directive) -> String {
    let told = match d.name.as_str() {
        "if" => return asked(d),
        "env" | "proxy_set_body" | "secure_link_md5" | "secure_link_secret" => 0,
        n if n.starts_with("more_") || n.contains("_by_lua") => 0,
        "add_trailer" | "js_var" | "set" => 1,
        n if n.ends_with("_header") || n.ends_with("_param") => 1,
        _ => d.args.len(),
    };
    named(d, told)
}

/// The name of a directive and the first `told` words after it, with those
/// behind them that only name variables.
fn named(d: &Directive, told: usize) -> String {
    let mut s = d.name.clone();
    for (i, a) in d.args.iter().enumerate() {
        s.push(' ');
        if i >= told && !only_variables(a) {
            s.push('…');
            break;
        }
        s.push_str(a);
    }
    s
}

/// What an `if` asks. The text it looks for is told where every visitor
/// knows it.
fn asked(d: &Directive) -> String {
    const KNOWN: &[&str] = &[
        "host",
        "http_host",
        "https",
        "request_method",
        "scheme",
        "server_port",
        "uri",
    ];
    let file = |a: &String| a.starts_with("(-") || a.starts_with("(!-");
    match condition(d) {
        Some((name, op, value))
            if !op.is_empty() && !KNOWN.contains(&name) && !only_variables(value) =>
        {
            format!("if (${name} {op} …)")
        }
        // Neither a condition nor a look for a file: nobody knows what it is.
        None if !d.args.first().is_some_and(file) => named(d, 0),
        _ => named(d, d.args.len()),
    }
}

/// `outside`: next to the `http` block, where nothing is about requests.
fn walk_top(
    tree: &[Directive],
    outside: bool,
    imp: &mut Import,
    servers: &mut Vec<Directive>,
    top: &mut Ctx,
    maps: &mut Maps,
) {
    for d in tree {
        if !outside && !matches!(d.name.as_str(), "http" | "stream" | "mail") {
            maps.add(d);
        }
        match (d.name.as_str(), &d.block) {
            ("http", Some(b)) => walk_top(b, false, imp, servers, top, maps),
            ("server", Some(_)) => servers.push(d.clone()),
            ("upstream", Some(b)) => upstream(d, b, imp),
            ("stream", Some(b)) => super::streams::nginx(b, imp),
            ("mail", Some(_)) => imp.skip(
                at(d),
                "mail { … }",
                "mail proxying is not a gateway feature",
            ),
            (n, _) if outside => {
                if DEFAULTS.contains(&n) {
                    imp.default_applies(at(d), text(d));
                } else {
                    imp.skip(at(d), text(d), "not converted");
                }
            }
            ("include", _) => include(d, top, imp, true),
            // Read where a server listens.
            ("ssl", _) => {}
            _ => context(d, top, imp),
        }
    }
}

/// Whether an included file is one of those that hold only proxy, FastCGI,
/// type or TLS settings, by its usual name.
fn settings_only(d: &Directive) -> bool {
    let path = d.args.first().map_or("", String::as_str);
    matches!(
        path.rsplit('/').next().unwrap_or(path),
        "proxy_params"
            | "fastcgi_params"
            | "fastcgi.conf"
            | "fastcgi-php.conf"
            | "uwsgi_params"
            | "scgi_params"
            | "mime.types"
            | "options-ssl-nginx.conf"
            | "ssl-params.conf"
    )
}

/// Whether `path` is in one of the folders that packages have for sites.
fn in_a_site_folder(path: &str) -> bool {
    ["conf.d/", "sites-enabled/", "sites-available/"]
        .iter()
        .any(|f| path.contains(f))
}

/// Included files are never read. Ones that hold only proxy, FastCGI, type
/// or TLS settings are reported; files of server blocks (`conf.d`,
/// `sites-enabled`) at the `http` level are asked for; any other may hold
/// access rules, so the scope it sits in answers 403 until its content is
/// pasted in place of the `include`.
fn include(d: &Directive, ctx: &mut Ctx, imp: &mut Import, http_level: bool) {
    let path = d.args.first().map_or("", String::as_str);
    let server_files = http_level && in_a_site_folder(path);
    if settings_only(d) {
        imp.default_applies(at(d), text(d));
        if path.rsplit('/').next() == Some("proxy_params") {
            // It holds `proxy_set_header` lines, which take the place of
            // the parents'; the gateway writes those headers itself.
            let host = ("Host".to_owned(), "$http_host".to_owned());
            ctx.request_headers.own().push(host);
        }
    } else if server_files {
        imp.skip(
            at(d),
            text(d),
            "included files are not read: paste the server blocks they hold too",
        );
    } else {
        ctx.guards.insert("include".into(), (403, text(d)));
        imp.skip(
            at(d),
            text(d),
            "included files are not read and may hold access rules: this scope answers 403 until you paste the file's content in place of the include",
        );
    }
}

/// Why a text without a server block is refused. The main file of most
/// systems only includes its sites: the answer is then the command that puts
/// them behind it in one file, so that its own rules hold for them.
fn no_server(tree: &[Directive]) -> String {
    let http = tree.iter().find(|d| d.name == "http");
    let level = http.and_then(|d| d.block.as_deref()).unwrap_or(tree);
    // For a shell: nothing that is more than a path to one.
    let plain =
        |p: &&String| (p.chars()).all(|c| c.is_ascii_alphanumeric() || "/._-*?".contains(c));
    let files: Vec<String> = (level.iter())
        .filter(|d| d.name == "include" && !settings_only(d))
        .filter_map(|d| d.args.first().filter(plain))
        .map(|p| {
            let folder = if p.starts_with('/') {
                ""
            } else {
                "/etc/nginx/"
            };
            format!("{folder}{p}")
        })
        .collect();
    if files.is_empty() {
        return "no server block found (give the http block or the server blocks)".into();
    }
    // A line that may stand for access rules closes every site.
    let delete = if files.iter().all(|f| in_a_site_folder(f)) {
        ""
    } else {
        ", and delete their `include` lines from it"
    };
    format!(
        "no server block found: this file only includes the sites, and included files are not \
         read. Put them behind it in one file and give that one: \
         `cat /etc/nginx/nginx.conf {} > sites.conf`{delete}",
        files.join(" ")
    )
}

pub(super) fn upstream(d: &Directive, body: &[Directive], imp: &mut Import) {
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
pub(super) fn seconds(t: &str) -> Option<u64> {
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

/// The lines of a directive that may come several times. The first one of a
/// level takes the place of all that its parents have.
#[derive(Debug, Clone)]
struct Lines<T> {
    list: Vec<T>,
    /// This level has lines of its own.
    here: bool,
}

impl<T> Default for Lines<T> {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            here: false,
        }
    }
}

impl<T: Clone> Lines<T> {
    /// The lines of this level, to add one that its source has.
    fn own(&mut self) -> &mut Vec<T> {
        if !std::mem::replace(&mut self.here, true) {
            self.list.clear();
        }
        &mut self.list
    }

    fn child(&self) -> Self {
        Self {
            list: self.list.clone(),
            here: false,
        }
    }
}

/// What a `server` or `location` sets that its locations inherit (NGINX
/// replaces a list directive when a child sets it at all).
#[derive(Debug, Clone, Default)]
struct Ctx {
    root: Option<String>,
    index: Vec<String>,
    try_files: Vec<String>,
    request_headers: Lines<(String, String)>,
    response_headers: Lines<(String, String)>,
    /// `proxy_hide_header`: what the application's answer loses.
    hidden_headers: Lines<String>,
    /// The `Host` for this level's own `proxy_pass`: a nested location has
    /// another.
    host: Option<String>,
    allow: Option<Vec<String>>,
    /// Addresses refused before `allow` is looked at.
    deny: Vec<String>,
    compress: bool,
    /// `client_max_body_size`; 0 is none.
    max_body: Option<u64>,
    /// What the `allow`/`deny` rules of this level have said so far.
    rules_here: AccessRules,
    /// Access rules this scope has that are not converted: the scope then
    /// answers this status instead of serving (fails closed).
    access_closed: Option<(u16, String)>,
    /// Same, for authentication and other protection, one slot per
    /// directive (`auth_basic`, `internal`, `auth_request`, `auth_jwt`,
    /// `limit_except`, `satisfy`, a refusing `if`, an unread `include`, a
    /// `listen` on one address, one the assistant does not know):
    /// `auth_basic off` clears only its own.
    guards: BTreeMap<String, (u16, String)>,
    /// NGINX takes the client's address from a header here (`real_ip`):
    /// address lists would be compared with the proxy's, which an allow
    /// list may well hold.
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

/// `allow`/`deny` rules of one level, read in order (the first that matches
/// a client counts). A level with any replaces its parent's.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum AccessRules {
    /// None: its parent's hold.
    #[default]
    None,
    /// Only `deny` so far.
    Deny,
    /// An `allow` among them.
    Allow,
    /// Nothing after the last can change the outcome.
    Decided,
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

/// Whom a scope refuses, to compare it with what serves its paths here.
#[derive(Debug)]
struct Rules {
    allow: Vec<String>,
    deny: Vec<String>,
    /// Everybody, as its protection is not converted.
    closed: bool,
}

impl Rules {
    fn of(ctx: &Ctx) -> Self {
        Self {
            allow: ctx.allow.clone().unwrap_or_default(),
            deny: ctx.deny.clone(),
            closed: ctx.closed().is_some(),
        }
    }

    fn any(&self) -> bool {
        self.closed || !self.allow.is_empty() || !self.deny.is_empty()
    }

    /// Whether nobody they refuse gets anything from `l`. Redirects come
    /// before access checks in NGINX too.
    fn kept_by(&self, l: &Location) -> bool {
        match l.action {
            Action::Respond(s) if s >= 400 => true,
            Action::Redirect { .. } | Action::RedirectHttps(_) => true,
            _ => !self.closed && l.mw.allow == self.allow && l.mw.deny == self.deny,
        }
    }
}

/// A location whose prefix NGINX also finds inside names (`location /admin`
/// covers `/admin.php`), which are another route's here.
#[derive(Debug)]
struct Inside {
    at: String,
    text: String,
    path: String,
    /// The path its neighbours are served from.
    parent: String,
    rules: Rules,
    status: u16,
    /// It comes before the expressions.
    first: bool,
}

/// Where a location stands among those of its server: its own priority, and
/// the one of an exact path in it.
#[derive(Debug, Default, Clone, Copy)]
struct Place {
    priority: i32,
    first: i32,
}

/// What a location tells its server as a whole.
#[derive(Debug, Default)]
struct Effects {
    /// Restricted locations whose neighbours must be restricted too.
    inside: Vec<Inside>,
    /// Restrictions of expressions that are not converted: any route may
    /// serve what they matched.
    lost: Vec<(String, String, Rules)>,
    /// Static routes answer 403: scripts were handed to a runner by a
    /// location that is not converted, so files must not be sent as source.
    close_static: bool,
    /// Every route answers 403 (redirects excepted): a restriction that
    /// could match any path was not converted.
    close_all: bool,
    /// A regular expression refused hidden files: static routes refuse
    /// them too; proxied ones would not.
    hidden_only: bool,
    /// The server's locations that refuse somebody.
    guarded: Guarded,
    /// Expressions for the paths a redirect keeps visitors out of.
    sent: Vec<Location>,
    /// The path of each location written so far, as the source has it.
    written: Vec<String>,
}

impl Ctx {
    /// For a nested level: inherits everything; its own rules start empty.
    fn child(&self, imp: &mut Import) -> Self {
        let entries = self.request_headers.list.len()
            + self.response_headers.list.len()
            + self.hidden_headers.list.len()
            + self.allow.as_ref().map_or(0, Vec::len)
            + self.deny.len()
            + self.index.len()
            + self.try_files.len()
            + self.guards.len()
            + self.zones.len();
        imp.charge(entries / 16);
        Ctx {
            rules_here: AccessRules::None,
            limit_req_here: false,
            request_headers: self.request_headers.child(),
            response_headers: self.response_headers.child(),
            hidden_headers: self.hidden_headers.child(),
            host: None,
            ..self.clone()
        }
    }

    fn closed(&self) -> Option<(u16, String)> {
        if let Some(c) = self.access_closed.as_ref().or(self.guards.values().next()) {
            return Some(c.clone());
        }
        let allow = self
            .allow
            .as_ref()
            .filter(|a| self.bind_only.as_ref() != Some(a));
        if self.real_ip && (!self.deny.is_empty() || allow.is_some()) {
            let lists = [("deny", Some(&self.deny)), ("allow", allow)];
            let lists: Vec<String> = lists
                .iter()
                .filter_map(|(k, l)| Some((k, l.filter(|l| !l.is_empty())?)))
                .map(|(k, l)| format!("{k} {}", l.join(" ")))
                .collect();
            return Some((
                403,
                format!(
                    "{} with real_ip (set the listener's trusted_proxies and the route's address lists by hand)",
                    lists.join(", ")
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

    /// Adds an `allow`/`deny` rule of this level (first match wins; the
    /// default is to allow).
    fn rule(&mut self, allow: bool, who: &str) {
        if self.rules_here == AccessRules::None {
            self.rules_here = AccessRules::Deny;
            self.access_closed = None;
            self.deny = Vec::new();
            // Nobody else reached a loopback listen, whatever its rules.
            self.allow = self.bind_only.clone();
        }
        let after_allow = self.rules_here == AccessRules::Allow;
        let closed = match (allow, who) {
            _ if self.rules_here == AccessRules::Decided => return,
            (true, "all") => {
                self.allow = self.bind_only.clone();
                None
            }
            (true, who) if after_allow => {
                self.allow.get_or_insert_default().push(who.to_owned());
                return;
            }
            (true, who) => {
                self.allow = Some(vec![who.to_owned()]);
                self.rules_here = AccessRules::Allow;
                return;
            }
            (false, "all") => (!after_allow).then(|| "deny all".to_owned()),
            // The gateway's deny list wins over its allow list, as a rule
            // that comes first does.
            (false, who) if !after_allow && ployrix_gateway_config::parse_cidr(who).is_ok() => {
                self.deny.push(who.to_owned());
                return;
            }
            (false, who) => Some(format!(
                "deny {who} after an allow rule (an exception to a deny list is not converted)"
            )),
        };
        self.access_closed = closed.map(|why| (403, why));
        self.rules_here = AccessRules::Decided;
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

/// Address and port of a `listen`: `*` for every IPv4 address.
fn socket(a: &str) -> (&str, &str) {
    if a.starts_with("unix:") {
        return (a, "");
    }
    let (host, port) =
        if let Some((host, port)) = a.strip_prefix('[').and_then(|a| a.split_once(']')) {
            (host, port.strip_prefix(':'))
        } else if a.parse::<u16>().is_ok() {
            ("*", Some(a))
        } else {
            a.rsplit_once(':').map_or((a, None), |(h, p)| (h, Some(p)))
        };
    let host = if matches!(host, "" | "0.0.0.0") {
        "*"
    } else {
        host
    };
    (host, port.unwrap_or("80"))
}

/// The one address a `listen` is on; `None` for every address.
fn listen_host(a: &str) -> Option<&str> {
    Some(socket(a).0).filter(|h| !matches!(*h, "*" | "::"))
}

/// Whether a server has the switch `name` on, by itself or from `http`.
fn switched_on(name: &str, server: &[Directive], http: &[Directive]) -> bool {
    let last = |level: &'_ [Directive]| {
        let own = level.iter().rev().find(|s| s.name == name)?;
        Some(own.args.first().is_some_and(|a| a == "on"))
    };
    last(server).or_else(|| last(http)).unwrap_or(false)
}

/// The addresses and ports that speak TLS because this server says so: they
/// do for every server that listens on them.
fn tls_sockets<'a>(d: &'a Directive, http: &[Directive]) -> Vec<(&'a str, &'a str)> {
    let body = d.block.as_deref().unwrap_or_default();
    let all = switched_on("ssl", body, http);
    (body.iter())
        .filter(|s| s.name == "listen" && (all || s.args.iter().any(|a| a == "ssl")))
        .filter_map(|s| Some(socket(s.args.first()?)))
        .collect()
}

/// The ports where `[::]` is for IPv4 too because this server says so: it is
/// for every server that listens there. NGINX has it for IPv6 alone.
fn both_families(d: &Directive) -> impl Iterator<Item = &str> {
    (d.block.iter().flatten())
        .filter(|s| s.name == "listen" && s.args.iter().any(|a| a == "ipv6only=off"))
        .filter_map(|s| Some(socket(s.args.first()?)))
        .filter_map(|(host, port)| (host == "::").then_some(port))
}

fn is_loopback(h: &str) -> bool {
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

/// Whom NGINX lets in before it looks at a request.
#[derive(Debug, Clone, PartialEq)]
struct Door<'a> {
    /// The addresses it listens on, when they are not all.
    only: Vec<&'a str>,
    /// `ssl_reject_handshake on`: nobody.
    shut: bool,
}

/// What a server listens on by one scheme: the most usual of `listens`, its
/// port and the door. `None` without any. The port is `None` too where
/// visitors come by several: who does not reach the most usual address has
/// another one.
fn reached<'a>(
    listens: &[&'a str],
    shut: bool,
    both: &HashSet<&str>,
) -> Option<(Listener, Option<&'a str>, Door<'a>)> {
    let each = listens.iter().map(|a| {
        let (host, port) = socket(a);
        let on = Listener {
            other_port: !usual_port(a),
            some_addresses: listen_host(a).is_some(),
            ipv6_only: host == "::" && !both.contains(port),
        };
        (on, port)
    });
    let (on, port) = each.min_by_key(|e| e.0)?;
    let every = !on.some_addresses && !on.ipv6_only;
    let one = every || listens.iter().all(|a| socket(a).1 == port);
    let only = listens
        .iter()
        .map(|a| listen_host(a))
        .collect::<Option<_>>();
    let only = only.unwrap_or_default();
    Some((on, one.then_some(port), Door { only, shut }))
}

fn server(d: &Directive, imp: &mut Import, http: &Http<'_>) -> Vec<(Listener, Site)> {
    let body = d.block.as_deref().unwrap_or_default();
    let is_on = |name| switched_on(name, body, http.level);
    let all = is_on("ssl");
    let (mut tls, mut plain) = (Vec::new(), Vec::new());
    let mut hosts = Vec::new();
    // The line that says it is for other names too.
    let mut others = None;
    for s in body {
        match (s.name.as_str(), s.args.first()) {
            ("listen", Some(a)) => {
                let secure = s.args.iter().any(|a| a == "ssl" || a == "quic");
                if all || secure || http.tls.contains(&socket(a)) {
                    tls.push(a.as_str());
                } else {
                    plain.push(a.as_str());
                }
                if !usual_port(a) && !a.starts_with("unix:") {
                    imp.skip(
                        at(s),
                        text(s),
                        "port other than 80/443: served on the gateway's HTTP(S) listeners",
                    );
                }
            }
            ("server_name", _) => {
                for n in &s.args {
                    if n == "_" || n.is_empty() {
                        others = Some(s);
                    } else if n.starts_with('~') {
                        imp.skip(
                            at(s),
                            n.clone(),
                            "regular-expression names are not converted",
                        );
                    } else if let Some(rest) = n.strip_prefix('.') {
                        hosts.push(rest.to_owned());
                        hosts.push(format!("*.{rest}"));
                    } else {
                        hosts.push(n.clone());
                    }
                }
            }
            _ => {}
        }
    }
    if hosts.is_empty() {
        let what = "server { … }";
        match for_other_names(body, tls.is_empty(), is_on("ssl_reject_handshake")) {
            Some(why) => imp.harmless(at(d), what, why),
            None => imp.skip(
                at(d),
                what,
                "has no host name to match: it is for every other name. Add a catch-all route (*) by hand if wanted",
            ),
        }
        return Vec::new();
    }
    if let Some(s) = others {
        imp.skip(
            at(s),
            text(s),
            "default server: add a catch-all route (*) by hand if wanted",
        );
    }
    if tls.is_empty() && plain.is_empty() {
        if all { &mut tls } else { &mut plain }.push("80");
    }
    let tls = reached(&tls, is_on("ssl_reject_handshake"), &http.both);
    let plain = reached(&plain, false, &http.both);
    let mut sites = Vec::new();
    // Most are the same for both.
    let mut done: Vec<(Door<'_>, Cow<'_, [Directive]>, Vec<Location>)> = Vec::new();
    for (https, on) in [(true, tls), (false, plain)] {
        let Some((listener, port, door)) = on else {
            continue;
        };
        for (kind, lines) in told_apart(body, &hosts, Came { https, port }, &http.maps, imp) {
            let known = (done.iter()).find(|(by, of, _)| *by == door && same(of, &lines));
            let locations = match known {
                Some((.., locations)) => {
                    (locations.iter()).all(|l| imp.charge_route(&l.mw, &l.action));
                    locations.clone()
                }
                None => {
                    let locations = converted(d, &lines, &door, &http.top, imp);
                    done.push((door.clone(), lines, locations.clone()));
                    locations
                }
            };
            if let Some(said) = &kind.forwarded {
                imp.skip(
                    at(d),
                    said.to_string(),
                    "as in the source, a proxy in front is believed that says by this header how a visitor came: put its addresses in the listener's trusted_proxies",
                );
            }
            sites.push((
                listener,
                Site {
                    at: at(d),
                    hosts: kind.hosts,
                    tls: https,
                    forwarded: kind.forwarded,
                    locations,
                },
            ));
        }
    }
    sites
}

/// Why a server without a name of its own is not missed, where the gateway
/// does the same by itself.
fn for_other_names(body: &[Directive], plain: bool, shut: bool) -> Option<&'static str> {
    const REFUSED: &str = "names without a route are refused here too";
    let answer = |d: &Directive| match d.args.as_slice() {
        [code] if matches!(code.as_str(), "403" | "404" | "410" | "421" | "444") => Some(REFUSED),
        [code, _] if plain && code.starts_with('3') && to_itself(d) => {
            Some("each site served by HTTPS gets this redirect of its own")
        }
        _ => None,
    };
    let (mut of_all, mut of_root) = (None, None);
    for d in body {
        match (d.name.as_str(), d.block.as_deref()) {
            ("return", _) => of_all = of_all.or(Some(answer(d)?)),
            ("location", Some(lines)) => match d.args.as_slice() {
                // Validation is the gateway's own work.
                [.., path] if path.starts_with("/.well-known/acme-challenge") => {}
                [path] if path == "/" => match lines {
                    [d] if d.name == "return" => of_root = Some(answer(d)?),
                    _ => return None,
                },
                _ => return None,
            },
            ("listen" | "server_name" | "root" | "index" | "http2" | "http3" | "add_header", _) => {
            }
            (name, None) if name.starts_with("ssl_") || name.ends_with("_log") => {}
            ("server_tokens", None) => {}
            _ => return None,
        }
    }
    of_all.or(of_root).or(shut.then_some(REFUSED))
}

/// The `lines` of the server `d` as routes, for those who come by `door`.
fn converted(
    d: &Directive,
    lines: &[Directive],
    door: &Door<'_>,
    top: &Ctx,
    imp: &mut Import,
) -> Vec<Location> {
    let mut ctx = top.child(imp);
    let mut locations = Vec::new();
    let mut first = Vec::new();
    for s in lines {
        match s.name.as_str() {
            "listen" | "ssl" | "server_name" => {}
            "location" => locations.push(s),
            "return" | "rewrite" => first.push(s),
            "ssl_certificate" | "ssl_certificate_key" => imp.skip(
                at(s),
                text(s),
                "certificate files are not read: HTTPS uses ACME (or import the certificate in Certificates)",
            ),
            "include" => include(s, &mut ctx, imp, false),
            _ => context(s, &mut ctx, imp),
        }
    }
    if door.shut {
        let what = "ssl_reject_handshake on".to_owned();
        ctx.guards
            .insert("ssl_reject_handshake".into(), (403, what));
    }
    // Listening on some addresses only limits who reached the server; the
    // gateway serves every address, so that limit becomes an allow list
    // (loopback) or closes the server (any other address).
    if !door.only.is_empty() {
        if door.only.iter().all(|h| is_loopback(h)) {
            ctx.bind_only = Some(LOOPBACK.iter().map(|x| (*x).to_owned()).collect());
            // Also when something else closes the server: a location may
            // lift that (`auth_basic off`), but not the listen.
            if ctx.allow.is_none() {
                ctx.allow = ctx.bind_only.clone();
            }
        } else {
            let what = format!("listen {}", door.only.join(", "));
            imp.skip(
                at(d),
                what.clone(),
                "the server listens on these addresses only; the gateway serves every address, so it answers 403 until you add an allow list for the clients that reached it",
            );
            ctx.guards.insert("listen".into(), (403, what));
        }
    }
    let mut locs = Vec::new();
    let guarded = Guarded::of(&locations, imp);
    led_by_conditions(lines, false, &guarded, &mut ctx, imp);
    let answers = answers(&first, (true, false), &guarded, imp);
    if let Some(r) = answers.whole {
        locs.push(Location::whole(r.at, r.action));
    } else {
        let mut fx = Effects {
            guarded,
            ..Effects::default()
        };
        let first = first_priority(&locations);
        for (at, x, status) in answers.parts {
            fx.sent.push(Location {
                regex: Some(x),
                priority: first.unwrap_or(0) + 1,
                ..Location::whole(at, Action::Respond(status))
            });
        }
        let mut next = first.unwrap_or(0);
        for l in &locations {
            let mut place = Place {
                priority: 0,
                first: first.unwrap_or(0),
            };
            match l.args.first().map(String::as_str) {
                Some("~" | "~*") if first.is_some() => {
                    next -= 1;
                    place.priority = next;
                }
                Some("^~") => place.priority = place.first,
                _ => {}
            }
            let above = beside(l, &locations, imp);
            location(l, place, &ctx, &above, imp, &mut locs, &mut fx);
        }
        let folders: Vec<String> = (locs.iter().zip(&fx.written))
            .filter(|(l, w)| !l.exact && l.regex.is_none() && w.ends_with('/') && *w != "/")
            .map(|(l, _)| l.prefix.clone())
            .collect();
        // Where `/x/` has a location of its own, `/x` has the other names
        // that begin with it.
        let slashed: HashSet<&str> = (fx.written.iter())
            .filter_map(|w| w.strip_suffix('/'))
            .collect();
        for s in &mut fx.sent {
            if let (Some(x), Some(p)) = (&mut s.regex, &s.begins)
                && slashed.contains(p.as_str())
            {
                x.push_str("([^/]|$)");
            }
        }
        one_of_each(&mut locs, &fx.written, imp);
        sent_with_their_folder(&folders, &locs, &mut fx.sent, imp);
        // Of two with one expression the first is taken, so not one that
        // comes later in NGINX.
        let written: HashMap<&str, i32> = (locs.iter())
            .filter_map(|l| Some((l.regex.as_deref()?, l.priority)))
            .collect();
        let before = |s: &Location| {
            let x = s.regex.as_deref().and_then(|x| written.get(x));
            x.is_none_or(|p| *p <= s.priority)
        };
        fx.sent.retain(before);
        locs.splice(0..0, fx.sent.drain(..));
        if !locs
            .iter()
            .any(|l| l.prefix == "/" && !l.exact && l.regex.is_none())
            && let Some(action) =
                static_action(&ctx).or_else(|| ctx.closed().map(|c| Action::Respond(c.0)))
        {
            let action = ctx.guard(action, at(d), imp);
            locs.push(Location {
                at: at(d),
                prefix: "/".into(),
                exact: false,
                regex: None,
                taken: None,
                begins: None,
                priority: 0,
                methods: Vec::new(),
                action,
                mw: mw(&ctx),
            });
        }
        close(&mut locs, fx, at(d), imp);
    }
    locs
}

/// Whether a `listen` address is on port 80 or 443.
fn usual_port(a: &str) -> bool {
    matches!(socket(a).1, "80" | "443")
}

/// NGINX looks for a location again for the index or fallback of a folder,
/// so an expression may hand it to an application or ask for a password.
/// The gateway sends the file: such static routes are closed.
fn close_handled_files(locs: &mut [Location], imp: &mut Import) {
    let handled: Vec<_> = locs
        .iter()
        .filter(|l| l.restricts() || !matches!(l.action, Action::Static { .. }))
        .filter_map(|l| imp.compile(l.regex.as_ref()?).ok())
        .collect();
    if handled.is_empty() {
        return;
    }
    let matched = |p: &str| handled.iter().any(|r| r.is_match(p));
    let page = |n: &str| n.ends_with(".html") || n.ends_with(".htm");
    for l in locs {
        let Action::Static {
            index, fallback, ..
        } = &l.action
        else {
            continue;
        };
        if !imp.charge(handled.len() * (1 + 2 * index.len()) / 64) {
            return;
        }
        // Folders are asked for with a slash at the end. Their index can be
        // anywhere: only pages are taken for files.
        let folders = match &l.regex {
            Some(x) => imp.takes_folders(x),
            None => !l.exact || l.prefix.ends_with('/'),
        };
        let file = index.iter().filter(|_| folders).find(|n| {
            !page(n)
                || matched(&format!("/{n}"))
                || matched(&format!("{}/{n}", l.prefix.trim_end_matches('/')))
        });
        let found = file.or(fallback.as_ref().filter(|f| matched(f))).cloned();
        if let Some(f) = found {
            imp.skip(
                l.at.clone(),
                f,
                "a regular-expression location may handle this file, which the gateway would send as it is: these static files answer 403 until you set the route up by hand",
            );
            l.action = Action::Respond(403);
        }
    }
}

/// Applies what the locations said about the server as a whole.
fn close(locs: &mut Vec<Location>, mut fx: Effects, at: String, imp: &mut Import) {
    let refuses = |a: &Action| matches!(a, Action::Respond(s) if *s >= 400);
    // Each is held against every location.
    let rules = fx.lost.iter().map(|l| &l.2);
    let entries: usize = rules
        .chain(fx.inside.iter().map(|i| &i.rules))
        .map(|r| 4 + r.allow.len() + r.deny.len())
        .sum();
    if !imp.charge(entries.saturating_mul(locs.len()) / 256) {
        return;
    }
    for (at, text, rules) in &fx.lost {
        if !locs.iter().all(|l| rules.kept_by(l)) {
            fx.close_all = true;
            imp.skip(
                at.clone(),
                text.clone(),
                "this location is not converted and does not let in everybody the others do: every route of this server answers 403 until you add it by hand",
            );
        }
    }
    let mut shut = Vec::new();
    let mut close_regex = false;
    for i in &fx.inside {
        let serves = locs
            .iter()
            .filter(|l| !l.exact && l.regex.is_none())
            .filter(|l| within((&l.prefix, false), (&i.parent, false)))
            .max_by_key(|l| l.prefix.len());
        let before = i.first
            && locs
                .iter()
                .any(|l| l.regex.is_some() && !i.rules.kept_by(l));
        if serves.is_some_and(|l| i.rules.kept_by(l)) && !before {
            continue;
        }
        imp.skip(
            i.at.clone(),
            i.text.clone(),
            &format!(
                "NGINX matches this prefix inside names too ({path} also covers {path}.php); the gateway matches whole path segments, so {} answers {} until you write the location with a trailing slash or add routes by hand",
                i.parent,
                i.status,
                path = i.path,
            ),
        );
        shut.push((i.parent.clone(), i.status));
        close_regex |= before;
    }
    if close_regex {
        for l in locs.iter_mut().filter(|l| l.regex.is_some()) {
            l.action = Action::Respond(403);
        }
    }
    close_handled_files(locs, imp);
    for (prefix, status) in shut {
        match locs
            .iter_mut()
            .find(|l| !l.exact && l.regex.is_none() && l.prefix == prefix)
        {
            Some(l) if !refuses(&l.action) => l.action = Action::Respond(status),
            Some(_) => {}
            None => locs.push(Location {
                at: at.clone(),
                prefix,
                exact: false,
                regex: None,
                taken: None,
                begins: None,
                priority: 0,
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
        if !locs
            .iter()
            .any(|l| l.prefix == "/" && !l.exact && l.regex.is_none())
        {
            locs.push(Location {
                at,
                prefix: "/".into(),
                exact: false,
                regex: None,
                taken: None,
                begins: None,
                priority: 0,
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
            let list = ctx.request_headers.own();
            match (s.args.first(), s.args.get(1)) {
                (Some(n), Some(v)) if n.eq_ignore_ascii_case("host") => {
                    if v.contains('$') && v != "$proxy_host" {
                        imp.default_applies(at(s), text(s));
                    }
                    list.push((n.clone(), v.clone()));
                }
                (Some(n), _) if super::OWN_HEADERS.contains(&n.to_ascii_lowercase().as_str()) => {
                    imp.default_applies(at(s), text(s));
                }
                (Some(n), Some(v)) if !v.contains('$') => {
                    if let Err(why) = line(list, n, v, true) {
                        imp.skip(at(s), text(s), why);
                    }
                }
                (Some(n), Some(v)) => {
                    let own = format!("http_{}", n.to_ascii_lowercase().replace('-', "_"));
                    if variables(v).any(|x| x == own) {
                        // The visitor's own, which the application gets.
                        if v.trim_start_matches(['$', '{']).trim_end_matches('}') == own {
                            imp.default_applies(at(s), text(s));
                        } else {
                            let why = "headers built from variables are not converted: the application gets the visitor's";
                            imp.skip(at(s), text(s), why);
                        }
                        return;
                    }
                    // Nobody would replace a visitor's now.
                    if !list.iter().any(|(k, _)| k.eq_ignore_ascii_case(n)) {
                        let _ = line(list, n, "", true);
                    }
                    let why = "headers built from variables are not converted: the application does not get this one, nor what a visitor sends in its place";
                    imp.skip(at(s), text(s), why);
                }
                _ => imp.skip(at(s), text(s), "it names no header and value"),
            }
        }
        "add_header" => {
            let list = ctx.response_headers.own();
            match (s.args.first(), s.args.get(1)) {
                // NGINX sends no empty header; such a line is there to end
                // what its parents say.
                (Some(_), Some(v)) if v.is_empty() => {}
                (Some(n), Some(v)) if !v.contains('$') => {
                    let adds = if super::has_many_values(n) { "+" } else { "" };
                    if let Err(why) = line(list, &format!("{adds}{n}"), v, false) {
                        imp.skip(at(s), text(s), why);
                    }
                    let kept = ["cache-control", "expires"]
                        .iter()
                        .any(|k| n.eq_ignore_ascii_case(k))
                        && !["no-store", "no-cache", "private"].iter().any(|k| v.contains(k));
                    if kept && s.args.get(2).is_none_or(|a| a != "always") {
                        let why = "it is sent with errors too: NGINX adds it to good answers only, unless it says `always`";
                        imp.skip(at(s), text(s), why);
                    }
                }
                _ => imp.skip(
                    at(s),
                    text(s),
                    "headers built from variables are not converted",
                ),
            }
        }
        "proxy_hide_header" => {
            let list = ctx.hidden_headers.own();
            for n in s.args.iter().take(1) {
                match super::put_header(&mut BTreeMap::new(), n, "", false) {
                    Ok(()) => list.push(n.clone()),
                    Err(why) => imp.skip(at(s), text(s), why),
                }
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
            ctx.guards.insert("auth_basic".into(), (403, text(s)));
        }
        "auth_basic_user_file" => imp.skip(
            at(s),
            text(s),
            "password files are not read: add basic-auth users (bcrypt) by hand",
        ),
        "internal" => {
            ctx.guards.insert("internal".into(), (404, "internal".into()));
        }
        "auth_request" if off(s) => {
            ctx.guards.remove("auth_request");
        }
        "auth_request" => {
            ctx.guards.insert("auth_request".into(), (403, text(s)));
        }
        "auth_jwt" if off(s) => {
            ctx.guards.remove("auth_jwt");
        }
        "auth_jwt" => {
            ctx.guards.insert("auth_jwt".into(), (403, text(s)));
        }
        "ssl_verify_client" if off(s) => {
            ctx.guards.remove("ssl_verify_client");
        }
        // Optional ones too: the application was told the outcome in a
        // header, which nobody would set now.
        "ssl_verify_client" => {
            ctx.guards.insert("ssl_verify_client".into(), (403, text(s)));
        }
        "limit_except" => {
            ctx.guards.insert("limit_except".into(), (403, text(s)));
        }
        "satisfy" if s.args.first().is_some_and(|a| a == "all") => {
            imp.default_applies(at(s), text(s));
        }
        "satisfy" => {
            ctx.guards.insert("satisfy".into(), (403, text(s)));
        }
        "if" => {
            if scan(std::slice::from_ref(s), true).0 {
                ctx.guards.insert("if".into(), (403, text(s)));
                imp.skip(
                    at(s),
                    text(s),
                    "conditions are not converted and this one may refuse clients: the scope answers 403 until you add a rule by hand (for example a WAF or allow list)",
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
                    ctx.guards.insert("limit_req".into(), (403, text(s)));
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
        "client_max_body_size" => match s.args.first().and_then(|a| bytes(a)) {
            Some(n) => ctx.max_body = Some(n),
            None => imp.skip(
                at(s),
                text(s),
                "this is no size: the gateway's own limit applies, set the route's by hand",
            ),
        },
        "proxy_connect_timeout" | "proxy_read_timeout" | "proxy_send_timeout" => {
            imp.skip(at(s), text(s), "set the upstream's timeouts by hand")
        }
        "include" => include(s, ctx, imp, false),
        n if DEFAULTS.contains(&n) || n.starts_with("ssl_") || n.starts_with("gzip_") => {
            imp.default_applies(at(s), text(s));
        }
        n if refuses_nobody(n) => imp.skip(at(s), text(s), "not converted"),
        n if off(s) => {
            ctx.guards.remove(n);
        }
        n => {
            // Nobody here knows whether a password is in it either.
            ctx.guards.insert(n.to_owned(), (403, named(s, 0)));
            imp.skip(
                at(s),
                named(s, 0),
                "the assistant does not know this directive, which may be what refuses clients here: the scope answers 403 until you add that protection by hand (convert again without the line if it protects nothing)",
            );
        }
    }
}

/// A size as NGINX writes it: `512`, `8k`, `50m`, `2G`.
fn bytes(a: &str) -> Option<u64> {
    let (digits, unit) = match a.as_bytes().last()?.to_ascii_lowercase() {
        b'k' => (&a[..a.len() - 1], 10),
        b'm' => (&a[..a.len() - 1], 20),
        b'g' => (&a[..a.len() - 1], 30),
        _ => (a, 0),
    };
    let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let n = digits.parse::<u64>().ok().filter(|_| plain)?;
    n.checked_mul(1 << unit)
}

fn off(s: &Directive) -> bool {
    s.args.first().is_some_and(|a| a == "off")
}

/// The names of the variables in `a`.
fn variables(a: &str) -> impl Iterator<Item = &str> {
    a.split('$').skip(1).filter_map(|v| {
        let v = v.trim_start_matches('{');
        let end = v
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(v.len());
        // `$` at the end of an expression names nothing.
        (end > 0).then(|| &v[..end])
    })
}

/// Whether an `if` looks at which path is asked for, or how. One that asks
/// whether there is such a file (`-f`, `!-e`) does not.
fn about_the_path(d: &Directive) -> bool {
    const PATH: &[&str] = &[
        "uri",
        "document_uri",
        "request_uri",
        "request_filename",
        "request_method",
    ];
    // Only the first word is a test; elsewhere it is what is looked for.
    let mut words = (d.args.iter()).map(|a| a.trim_start_matches(['(', '!']));
    let first = words.find(|a| !a.is_empty());
    let file = matches!(first, Some("-f" | "-d" | "-e" | "-x"));
    !file
        && d.args
            .iter()
            .any(|a| variables(a).any(|v| PATH.contains(&v)))
}

/// Whether an `if` looks at who asks (a cookie, a header, an address, a
/// variable of the configuration's own) and not only at what for.
fn about_the_visitor(d: &Directive) -> bool {
    const REQUEST: &[&str] = &[
        "document_root",
        "document_uri",
        "host",
        "http_accept",
        "http_accept_language",
        "http_host",
        "http_user_agent",
        "http_x_forwarded_proto",
        "https",
        "request_filename",
        "request_method",
        "request_uri",
        "scheme",
        "server_name",
        "server_port",
        "uri",
    ];
    d.args
        .iter()
        .any(|a| variables(a).any(|v| !REQUEST.contains(&v)))
}

/// Whether directives refuse some clients (access rules, authentication,
/// `internal`, a 4xx `return`, one that sends those not signed in
/// elsewhere, with `goes` any that may lead to a sign-in page, anything the assistant does not know) and whether they hand
/// requests to a script runner (FastCGI, uWSGI, SCGI); nested blocks
/// included.
fn scan(block: &[Directive], goes: bool) -> (bool, bool) {
    let (mut refuses, mut scripts) = (false, false);
    for d in block {
        match d.name.as_str() {
            "deny" | "internal" | "limit_except" => refuses = true,
            // Alone it lets everybody in.
            "allow" => {}
            "satisfy" => refuses |= d.args.first().is_none_or(|a| a != "all"),
            "include" => refuses |= !settings_only(d),
            // Names of its own inside.
            "types" => continue,
            "if" if about_the_visitor(d) => {
                refuses |= d.block.iter().flatten().any(|s| {
                    let n = s.name.as_str();
                    matches!(n, "return" | "rewrite" | "proxy_pass") || runs_scripts(n)
                });
            }
            "return" => {
                let code = d.args.first().and_then(|c| c.parse::<u16>().ok());
                refuses |= code.is_some_and(|c| c >= 400) || goes && sent_away(d);
            }
            "rewrite" => refuses |= goes && sent_away(d),
            n if runs_scripts(n) => scripts = true,
            "if" | "proxy_pass" => {}
            n => refuses |= !refuses_nobody(n) && !off(d),
        }
        if let Some(b) = &d.block {
            // Mobile, language and HTTPS redirects refuse nobody.
            let (r, s) = scan(b, goes && (d.name != "if" || about_the_path(d)));
            refuses |= r;
            scripts |= s;
        }
    }
    (refuses, scripts)
}

/// Takes one more line for a header into `list`: NGINX sends them all. The
/// error says what of it is not kept.
fn line(
    list: &mut Vec<(String, String)>,
    name: &str,
    value: &str,
    of_request: bool,
) -> Result<(), &'static str> {
    super::put_header(&mut BTreeMap::new(), name, value, of_request)?;
    let had = list.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name));
    let Some((_, had)) = had else {
        list.push((name.to_owned(), value.to_owned()));
        return Ok(());
    };
    if had.is_empty() {
        value.clone_into(had);
        return Ok(());
    }
    match super::both_values(ployrix_gateway_config::ruled_header(name), had, value) {
        Some(both) => *had = both,
        // An empty line is none.
        None if value.is_empty() => {}
        None => {
            value.clone_into(had);
            return Err(super::LAST_VALUE);
        }
    }
    Ok(())
}

/// Header rules as the gateway takes them. What it writes itself was
/// reported where it was read.
fn header_rules(list: &[(String, String)], of_request: bool) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (n, v) in list.iter().filter(|(_, v)| !v.contains('$')) {
        let _ = super::put_header(&mut out, n, v, of_request);
    }
    out
}

/// The `Host` NGINX sends to `proxy_pass`: the name in it, unless told
/// otherwise. An application that is another site needs that name; one of
/// this site's is better off with the visitor's, which it builds its
/// addresses from (NGINX rewrites those in its redirects, the gateway does
/// not).
fn asked_host(p: &Directive, ctx: &mut Ctx, imp: &mut Import) {
    let told = (ctx.request_headers.list.iter().rev())
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone());
    let url = p.args.first().map(String::as_str).unwrap_or_default();
    let (https, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix("http://").unwrap_or(url)),
    };
    let name = rest.split('/').next().unwrap_or(rest);
    let bare = name.split(':').next().unwrap_or(name);
    let site = bare.contains('.')
        && !bare.contains('$')
        && bare.parse::<std::net::IpAddr>().is_err()
        && !imp.groups.iter().any(|g| g.name == name);
    let elsewhere = https && site;
    if site && !https && told.is_none() {
        imp.skip(
            at(p),
            format!("the name {name} as Host"),
            "the application is asked for the visitor's name: if it is another site, set the header Host of the route",
        );
    }
    let host = match told.as_deref() {
        Some("$proxy_host") => name,
        None if elsewhere => name,
        Some(v) if !v.contains('$') => v,
        _ => return,
    };
    let scheme = if https { "https://" } else { "" };
    let host = super::host_of(&format!("{scheme}{host}"));
    let mut rule = BTreeMap::new();
    match super::put_header(&mut rule, "Host", &host, true) {
        Ok(()) => ctx.host = rule.into_values().next(),
        Err(why) => imp.skip(at(p), format!("proxy_set_header Host {host}"), why),
    }
}

fn mw(ctx: &Ctx) -> Mw {
    let mut request_headers = header_rules(&ctx.request_headers.list, true);
    if let Some(h) = &ctx.host {
        request_headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
        request_headers.insert("Host".to_owned(), h.clone());
    }
    let mut response_headers = header_rules(&ctx.response_headers.list, false);
    for n in &ctx.hidden_headers.list {
        // The application's goes; a value of the configuration's stays.
        let of = |k: &String| super::ruled_header(k).eq_ignore_ascii_case(n);
        let set = response_headers.keys().find(|k| of(k)).cloned();
        let value = set.and_then(|k| response_headers.remove(&k));
        response_headers.insert(n.clone(), value.unwrap_or_default());
    }
    let max_body = {
        let mut m = Mw::default();
        ctx.max_body.into_iter().for_each(|n| m.limit_body(n));
        m.max_body
    };
    Mw {
        max_body,
        request_headers,
        response_headers,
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

/// The priority of what NGINX looks at before its expressions (`=`, `^~`),
/// which follow in their order, down to 1; everything else has 0. `None`
/// without expressions, and where priorities cannot say what NGINX does: a
/// longer prefix below one with `^~` brings the expressions back.
fn first_priority(locations: &[&Directive]) -> Option<i32> {
    let (mut number, mut plain, mut first) = (1_i32, Vec::new(), Vec::new());
    for l in locations {
        match l.args.as_slice() {
            [m, _] if m == "~" || m == "~*" => number += 1,
            [m, p] if m == "^~" => first.push(p.as_str()),
            [p] => plain.push(p.as_str()),
            _ => {}
        }
    }
    let split = |p: &&str| plain.iter().any(|q| q.len() > p.len() && q.starts_with(*p));
    (number > 1 && !first.iter().any(split)).then_some(number)
}

/// A regular-expression or named location that is not converted. One that refuses
/// clients could match any path, so the server closes; one that hands
/// scripts to a runner closes the server's static routes, so sources are
/// never sent as files. What it takes over from `parent` holds for its paths
/// too, whatever route has them now.
fn unconverted_location(
    l: &Directive,
    pattern: Option<&str>,
    parent: &Ctx,
    imp: &mut Import,
    fx: &mut Effects,
) {
    let body = l.block.as_deref().unwrap_or_default();
    let (refuses, scripts) = scan(body, true);
    if !refuses && pattern.is_some() {
        let mut ctx = parent.child(imp);
        // Said below, once.
        imp.unsaid(|imp| {
            for s in body.iter().filter(|s| s.name != "location") {
                context(s, &mut ctx, imp);
            }
        });
        let rules = Rules::of(&ctx);
        if rules.any() {
            fx.lost.push((at(l), text(l), rules));
        }
    }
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

/// Whether a line sets who gets in, in place of what the server says.
fn own_access(d: &Directive) -> bool {
    [
        "allow",
        "deny",
        "satisfy",
        "auth_basic",
        "auth_request",
        "auth_jwt",
        "ssl_verify_client",
    ]
    .contains(&d.name.as_str())
}

/// Whether a location is for one path only (`=`), and its path; an empty
/// one for expressions and named locations.
fn place_of(l: &Directive) -> (bool, &str) {
    match l.args.as_slice() {
        [m, p] if m == "=" => (true, p),
        [m, p] if m == "^~" => (false, p),
        [p] if p.starts_with('/') => (false, p),
        _ => (false, ""),
    }
}

/// The locations of `all` that NGINX prefers to `l` for some of its paths.
/// What is nested in `l` does not get those. One for `/x/` that hands
/// requests on takes `/x` too (it sends visitors to `/x/`).
fn beside<'a>(l: &Directive, all: &[&'a Directive], imp: &mut Import) -> Vec<(bool, &'a str)> {
    let nested = l.block.iter().flatten().any(|s| s.name == "location");
    if !nested || !imp.charge(all.len() / 64) {
        return Vec::new();
    }
    let (_, path) = place_of(l);
    let hands_on = |o: &Directive| {
        let mut inside = o.block.iter().flatten();
        inside.any(|s| s.name == "proxy_pass" || runs_scripts(&s.name))
    };
    let folders = (all.iter()).filter_map(|o| match place_of(o) {
        (false, p) if hands_on(o) => p.strip_suffix('/').map(|p| (true, p)),
        _ => None,
    });
    (all.iter().map(|o| place_of(o)))
        .chain(folders)
        .filter(|(exact, p)| p.starts_with(path) && (*exact || p.len() > path.len()))
        .collect()
}

/// NGINX sends `/x` to `/x/` where only that is a location, and a redirect
/// for `/x/` then takes the visitor along: here `/x` answers as `/x/` does.
fn sent_with_their_folder(
    folders: &[String],
    locs: &[Location],
    sent: &mut Vec<Location>,
    imp: &mut Import,
) {
    let exact: HashSet<&str> = (locs.iter())
        .filter(|l| l.exact)
        .map(|l| l.prefix.as_str())
        .collect();
    let mut more = Vec::new();
    for f in folders.iter().filter(|f| !exact.contains(f.as_str())) {
        if !imp.charge(sent.len() / 16) {
            return;
        }
        let with = sent.iter().find(|s| {
            let x = s.regex.as_deref().unwrap_or_default();
            let slash = format!("{f}/");
            imp.compiled(x)
                .is_ok_and(|x| x.is_match(&slash) && !x.is_match(f))
        });
        more.extend(with.map(|s| Location {
            prefix: f.clone(),
            exact: true,
            regex: None,
            ..s.clone()
        }));
    }
    sent.append(&mut more);
}

/// `/x` and `/x/` are one prefix for the gateway: the second has what is
/// under it, the first keeps the path itself. A nested location for the path
/// of its parent is the one NGINX takes. `written` has the paths as they
/// stand in the source.
fn one_of_each(locs: &mut Vec<Location>, written: &[String], imp: &mut Import) {
    let mut under: HashMap<(String, bool), usize> = HashMap::new();
    let plain = |l: &Location| !l.exact && l.regex.is_none();
    for (i, (l, w)) in locs.iter().zip(written).enumerate() {
        if plain(l) {
            under.insert((l.prefix.clone(), w.ends_with('/')), i);
        }
    }
    let exact: HashSet<String> = (locs.iter())
        .filter(|l| l.exact)
        .map(|l| l.prefix.clone())
        .collect();
    let priorities: Vec<i32> = locs.iter().map(|l| l.priority).collect();
    let mut asked: Vec<Location> = locs.iter().filter(|l| l.regex.is_some()).cloned().collect();
    asked.sort_by_key(|l| std::cmp::Reverse(l.priority));
    let mut i = 0;
    locs.retain_mut(|l| {
        let (at, slash) = (i, written.get(i).is_some_and(|w| w.ends_with('/')));
        i += 1;
        if !plain(l) {
            return true;
        }
        if under.get(&(l.prefix.clone(), slash)) != Some(&at) || !imp.charge(asked.len() / 16) {
            return false;
        }
        if !slash && let Some(slash) = under.get(&(l.prefix.clone(), true)) {
            // Before the prefix; where expressions come before the path in
            // NGINX, with what the first that matches does.
            let first = (asked.iter()).filter(|_| l.priority == 0).find(|a| {
                let x = a.regex.as_deref().unwrap_or_default();
                imp.compiled(x).is_ok_and(|x| x.is_match(&l.prefix))
            });
            if let Some(first) = first {
                imp.charge_route(&first.mw, &first.action);
                l.action = first.action.clone();
                l.mw = first.mw.clone();
            }
            l.exact = true;
            l.priority = l.priority.max(priorities[*slash]);
            return !exact.contains(&l.prefix);
        }
        true
    });
}

fn location(
    l: &Directive,
    place: Place,
    parent: &Ctx,
    above: &[(bool, &str)],
    imp: &mut Import,
    out: &mut Vec<Location>,
    fx: &mut Effects,
) {
    if !imp.spend() {
        return;
    }
    let mut regex = None;
    let (exact, path) = match l.args.as_slice() {
        [m, p] if m == "=" => (true, p.clone()),
        [m, p] if m == "^~" => (false, p.clone()),
        [m, p] if m == "~" || m == "~*" => {
            let any_case = if m == "~*" { "(?i)" } else { "" };
            let (_, scripts) = scan(l.block.as_deref().unwrap_or_default(), true);
            regex = imp
                .path_regex(&format!("{any_case}{p}"))
                .ok()
                .filter(|_| place.priority != 0 && !scripts);
            if regex.is_none() {
                unconverted_location(l, Some(p), parent, imp, fx);
                return;
            }
            (false, "/".to_owned())
        }
        [p] if p.starts_with('@') => {
            unconverted_location(l, None, parent, imp, fx);
            return;
        }
        [p] if !p.is_empty() => (false, p.clone()),
        // Of these NGINX takes only `""`: for all that no other is for.
        _ => {
            let (refuses, _) = scan(l.block.as_deref().unwrap_or_default(), true);
            fx.close_all |= refuses;
            let reason = if refuses {
                "not converted, and it refuses clients: every route of this server answers 403 until you add the restriction by hand"
            } else {
                "not converted"
            };
            imp.skip(at(l), text(l), reason);
            return;
        }
    };
    if !path.starts_with('/') {
        imp.skip(at(l), text(l), "not a path");
        return;
    }
    let mut ctx = parent.child(imp);
    let mut proxy = None;
    let mut nested = Vec::new();
    let mut first = Vec::new();
    // A handler that is not converted: the path answers 503 rather than
    // falling back to the parent's route or to files.
    let mut unconverted = false;
    for s in l.block.as_deref().unwrap_or_default() {
        match s.name.as_str() {
            "return" | "rewrite" => first.push(s),
            "proxy_pass" => proxy = Some(s),
            "location" => nested.push(s),
            "alias" => {
                unconverted = true;
                imp.skip(
                    at(s),
                    text(s),
                    "alias is not converted: the path answers 503 until you serve the folder with a static route by hand",
                );
            }
            n if runs_scripts(n) => {
                unconverted = true;
                imp.skip(
                    at(s),
                    text(s),
                    "the path answers 503 until you add a PHP route by hand (an application preset sets PHP up)",
                );
            }
            n if handler(n) => {
                unconverted = true;
                imp.skip(
                    at(s),
                    text(s),
                    "what answers here is not converted: the path answers 503 until you add a route by hand",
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
    let body = l.block.as_deref().unwrap_or_default();
    let lifted = Rules::of(parent).any() && body.iter().any(own_access);
    led_by_conditions(body, lifted, &fx.guarded, &mut ctx, imp);
    let Answers {
        whole: returned,
        parts,
        elsewhere,
    } = answers(&first, (false, lifted), &fx.guarded, imp);
    // Redirects of some paths: refused before anything else answers them.
    let (mut returned, mut own) = (returned, Vec::new());
    for (at, x, status) in parts {
        if exact {
            // The one path there is.
            if returned.is_none() && imp.compiled(&x).is_ok_and(|x| x.is_match(&path)) {
                returned = Some(Returned {
                    at,
                    action: Action::Respond(status),
                    sent: true,
                });
            }
        } else {
            own.push(Location {
                prefix: match path.ends_with('/') && regex.is_none() {
                    true => prefix.clone(),
                    false => "/".into(),
                },
                regex: Some(x),
                priority: place.first + 1,
                ..Location::whole(at, Action::Respond(status))
            });
        }
    }
    fx.sent.append(&mut own);
    // Whom the location itself turns away, not what is missing here.
    let refuses = match &returned {
        Some(Returned {
            action: Action::Respond(s),
            sent: false,
            ..
        }) if *s >= 400 => Some(*s),
        _ => ctx.closed().map(|c| c.0),
    };
    let answered = (returned.is_some() || unconverted) && refuses.is_none();
    let mut action = match (returned.map(|r| r.action), proxy) {
        (Some(a), _) => Some(a),
        (None, Some(p)) => {
            let action = proxy_pass(p, &path, exact, imp);
            asked_host(p, &mut ctx, imp);
            Some(action.unwrap_or(Action::Respond(503)))
        }
        (None, None) if unconverted => Some(Action::Respond(503)),
        // A location that only closes access (`deny all;`) still needs its
        // own route, or the parent's would serve its paths.
        (None, None) => static_action(&ctx).or_else(|| ctx.closed().map(|c| Action::Respond(c.0))),
    };
    // What serves such a location is not known here (`try_files … @app`,
    // the default root), but whom it refuses is: without a route of its
    // own its paths would go to a broader one, which may refuse nobody.
    let limited = ctx.limit_req_here && ctx.limit_req.is_some();
    let answered = answered || action.is_none();
    if action.is_none() && (ctx.allow.is_some() || !ctx.deny.is_empty() || limited) {
        imp.skip(
            at(l),
            text(l),
            "refuses or limits some clients but names nothing the gateway can serve (no proxy_pass, return or root): it answers 403 to everybody until you give the route an action by hand",
        );
        action = Some(Action::Respond(403));
    }
    // Nor does NGINX look for a broader location: it has a file of its
    // default folder there, or none.
    let action = action.unwrap_or_else(|| {
        let named = ctx.try_files.last().is_some_and(|f| f.starts_with('@'));
        let status = if elsewhere || named { 503 } else { 404 };
        imp.skip(
            at(l),
            text(l),
            &format!("has nothing the gateway can do (no proxy_pass, return or root): it answers {status} until you give the route an action by hand"),
        );
        Action::Respond(status)
    });
    let mine;
    {
        let action = ctx.guard(action, at(l), imp);
        // NGINX prefixes match inside names (`/admin` covers `/admin.php`),
        // the gateway's whole segments: what serves such names must refuse
        // whom this location does.
        let rules = Rules {
            closed: refuses.is_some(),
            ..Rules::of(&ctx)
        };
        // `/.` becomes an expression for all it begins.
        let whole = exact || path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
        // Where everybody gets the same answer for `/admin`, `/admin.php`
        // gets it too.
        let same = answered || matches!(action, Action::Respond(_));
        if same && !whole {
            let inside = Location {
                regex: Some(format!("^{}", super::quoted(&path))),
                begins: Some(path.clone()),
                priority: place.priority,
                ..Location::whole(at(l), action.clone())
            };
            fx.sent.push(inside);
        }
        if !whole && !same && rules.any() {
            let parent = match prefix.rsplit_once('/') {
                Some(("", _)) | None => "/".to_owned(),
                Some((dir, _)) => dir.to_owned(),
            };
            fx.inside.push(Inside {
                at: at(l),
                text: text(l),
                path: path.clone(),
                parent,
                rules,
                status: refuses.unwrap_or(403),
                first: place.priority > 0,
            });
        }
        out.push(Location {
            at: at(l),
            prefix,
            exact,
            regex: regex.clone(),
            taken: None,
            begins: None,
            priority: if exact { place.first } else { place.priority },
            methods: Vec::new(),
            action,
            mw: mw(&ctx),
        });
        fx.written.push(path.clone());
        mine = fx.written.len() - 1;
        let copied = out
            .last()
            .is_some_and(|l| imp.charge_route(&l.mw, &l.action));
        if !copied {
            return;
        }
    }
    for n in &nested {
        if regex.is_some() {
            unconverted_location(n, n.args.last().map(String::as_str), &ctx, imp, fx);
            continue;
        }
        let inside = n.args.last().is_some_and(|p| {
            p.starts_with(&path)
                || p.starts_with('@')
                || n.args.len() == 2 && n.args[0].starts_with('~')
        });
        if !imp.charge(above.len() / 64) {
            return;
        }
        let reached = !above.iter().any(|(exact, p)| {
            let (n_exact, n_path) = place_of(n);
            (*exact && n_exact && n_path == *p) || (!*exact && n_path.starts_with(p))
        });
        if inside && !reached {
            imp.skip(
                at(n),
                text(n),
                "never reached in NGINX: a location beside its parent is closer to these paths",
            );
        } else if inside {
            let place = match n.args.first().map(String::as_str) {
                // Tried before the server's: not converted here.
                Some("~" | "~*") => Place::default(),
                _ => place,
            };
            // NGINX sends `/x` on to a nested `/x/` that has a `…_pass`.
            let to = place_of(n);
            let passes = |s: &Directive| s.name.ends_with("_pass");
            if !exact
                && to == (false, format!("{path}/").as_str())
                && n.block.iter().flatten().any(passes)
                && !nested.iter().any(|n| place_of(n).1 == path)
            {
                fx.written[mine] = to.1.to_owned();
            }
            let mut above = above.to_vec();
            above.extend(beside(n, &nested, imp));
            location(n, place, &ctx, &above, imp, out, fx);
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
    let rewrite = rewrite
        .filter(|w| exact || prefix_of(path) != *w)
        .map(super::Rewrite::Matched);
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

/// What a `return`, or a redirect for every path, does here.
struct Returned {
    at: String,
    action: Action,
    /// A redirect, or what answers in place of one: it refuses nobody by
    /// itself.
    sent: bool,
}

/// What the `return` and `rewrite` lines of a scope answer before anything
/// else does.
#[derive(Default)]
struct Answers {
    whole: Option<Returned>,
    /// Expressions of paths sent elsewhere, and the status they answer.
    parts: Vec<(String, String, u16)>,
    /// A path goes on in another location: not followed.
    elsewhere: bool,
}

/// The locations of a server, and which of them refuse somebody, send them
/// away or only answer.
#[derive(Debug, Default)]
struct Guarded {
    /// Whether only this path, the path, and whether it is such a one.
    paths: Vec<(bool, String, bool)>,
    /// Those with an expression.
    expressions: Vec<String>,
}

impl Guarded {
    fn of(locations: &[&Directive], imp: &mut Import) -> Self {
        let mut out = Guarded::default();
        // Those that may lead to one, by a `rewrite` of their own.
        let mut open = Vec::new();
        for l in locations {
            let body = l.block.as_deref().unwrap_or_default();
            if !imp.charge(1 + body.len() / 16) {
                break;
            }
            let shut = scan(body, true).0 || body.iter().any(|s| s.name == "return");
            let (exact, path) = place_of(l);
            if !path.is_empty() {
                out.paths.push((exact, path.to_owned(), shut));
            } else if shut {
                out.expression(l);
            }
            let to = handed_on(body);
            if !shut && !to.is_empty() {
                open.push((l, out.paths.len(), to));
            }
        }
        // NGINX follows ten at most.
        for _ in 0..10 {
            let before = open.len();
            open.retain(|(l, i, to)| {
                let shut = to.iter().any(|to| out.reached_by(to, imp));
                if shut && place_of(l).1.is_empty() {
                    out.expression(l);
                } else if shut {
                    out.paths[i - 1].2 = true;
                }
                !shut
            });
            if open.len() == before {
                break;
            }
        }
        out
    }

    fn expression(&mut self, l: &Directive) {
        match l.args.as_slice() {
            [m, p] if m == "~" => self.expressions.push(p.clone()),
            [m, p] if m == "~*" => self.expressions.push(format!("(?i){p}")),
            _ => {}
        }
    }

    /// Whether a path rewritten to `to` may be in one of them.
    fn reached_by(&self, to: &str, imp: &mut Import) -> bool {
        let to = to.split('?').next().unwrap_or_default();
        let fixed = to.split('$').next().unwrap_or_default();
        let open = fixed.len() < to.len();
        if !imp.charge((self.paths.len() + self.expressions.len()) / 16) {
            return true;
        }
        // The location NGINX takes, as far as the path is known, and those
        // the rest of it may lead to.
        let mut nearest: Option<&(bool, String, bool)> = None;
        for l in &self.paths {
            let (exact, p, shut) = l;
            let folder = p.strip_suffix('/') == Some(fixed);
            if *shut && (folder || open && p.starts_with(fixed)) {
                return true;
            }
            let here = if *exact {
                fixed == p
            } else {
                fixed.starts_with(p.as_str())
            };
            if here && nearest.is_none_or(|n| !n.0 && (*exact || p.len() > n.1.len())) {
                nearest = Some(l);
            }
        }
        nearest.is_some_and(|n| n.2)
            || (self.expressions.iter())
                .any(|x| imp.compiled(x).map_or(true, |x| x.is_match(fixed)))
    }
}

/// Where the `rewrite` lines of a location, or of an `if`, send paths to
/// look for another location.
pub(super) fn handed_on(block: &[Directive]) -> Vec<&str> {
    let mut out = Vec::new();
    for d in block {
        let stays = redirects(d).is_some() || d.args.get(2).is_some_and(|f| f == "break");
        if d.name == "rewrite" && !stays {
            out.extend(d.args.get(1).map(String::as_str));
        }
        out.extend(d.block.iter().flat_map(|b| handed_on(b)));
    }
    out
}

/// Closes a scope with a condition that sends paths to a location that
/// refuses clients (`lifted`: to any).
fn led_by_conditions(
    block: &[Directive],
    lifted: bool,
    guarded: &Guarded,
    ctx: &mut Ctx,
    imp: &mut Import,
) {
    for s in block.iter().filter(|s| s.name == "if") {
        let to = handed_on(s.block.as_deref().unwrap_or_default());
        if to.iter().any(|to| lifted || guarded.reached_by(to, imp)) {
            ctx.guards.insert("if".into(), (403, text(s)));
            imp.skip(
                at(s),
                text(s),
                "it sends requests to a location that refuses clients: the scope answers 403 until you add a rule by hand",
            );
        }
    }
}

/// The status of a `rewrite` that answers with a redirect.
fn redirects(d: &Directive) -> Option<u16> {
    let away = |to: &String| {
        ["http://", "https://", "$scheme"]
            .iter()
            .any(|s| to.starts_with(s))
    };
    match d.args.get(2).map(String::as_str) {
        Some("permanent") => Some(301),
        Some("redirect") => Some(302),
        _ => d.args.get(1).is_some_and(away).then_some(302),
    }
}

/// Whether a `return` or `rewrite` sends visitors elsewhere for now, or may.
fn sent_away(d: &Directive) -> bool {
    if d.name == "rewrite" {
        return redirects(d) == Some(302);
    }
    match d.args.first().map(|c| c.parse::<u16>()) {
        Some(Ok(c)) => {
            matches!(c, 302 | 303 | 307) && !d.args.get(1).is_some_and(|u| same_on_https(u))
        }
        Some(Err(_)) => true,
        None => false,
    }
}

fn same_on_https(url: &str) -> bool {
    [
        "https://$host$request_uri",
        "https://$server_name$request_uri",
        "https://$http_host$request_uri",
    ]
    .contains(&url)
}

/// `server`: the lines are the server's own, not a location's. `lifted`: the
/// location lets in whom the server refuses, and with it all others.
fn answers(
    list: &[&Directive],
    (server, lifted): (bool, bool),
    guarded: &Guarded,
    imp: &mut Import,
) -> Answers {
    const ALL: &[&str] = &[
        "^", "^/", "/", ".*", "^.*", "^.*$", "^.+$", "^/.*", "^/.*$", "(.*)", "^(.*)", "^(.*)$",
        "(.+)", "^(.+)", "^(.+)$", "(/.*)", "^(/.*)", "^(/.*)$", "^/(.*)", "^/(.*)$", "^/?(.*)",
        "^/?(.*)$",
    ];
    let mut out = Answers::default();
    // Whether a line above may have changed the path.
    let mut moved = false;
    for d in list {
        if d.name == "return" {
            out.whole = Some(ret(d, imp));
            break;
        }
        let (Some(pattern), Some(to)) = (d.args.first(), d.args.get(1)) else {
            imp.skip(at(d), text(d), "not converted");
            continue;
        };
        let all = !moved && ALL.contains(&pattern.as_str());
        let code = redirects(d);
        // The status where it would have to be converted, and what it is.
        let (status, what) = match code {
            Some(301) => (503, "a redirect"),
            Some(_) => (403, "a redirect that may keep visitors out"),
            None => {
                out.elsewhere = true;
                let flag = d.args.get(2).map(String::as_str);
                // With `last` and `break` no line below sees the new path.
                moved |= flag.is_none();
                let stays = !server && flag == Some("break");
                if stays || !lifted && !guarded.reached_by(to, imp) {
                    imp.skip(
                        at(d),
                        text(d),
                        "rewrites are not converted (prefix rewrites come from proxy_pass)",
                    );
                    continue;
                }
                (
                    403,
                    "a rewrite to a location that refuses clients or sends them away",
                )
            }
        };
        if let (true, Some(code)) = (all, code) {
            // The same as a `return`; `?` only drops the parameters.
            let to = to.strip_suffix('?').unwrap_or(to);
            let kept = match pattern.contains("/(") || pattern.contains("?(") {
                true => to.strip_suffix("/$1"),
                false => to.strip_suffix("$1").filter(|_| pattern.contains('(')),
            };
            let url = kept.map_or_else(|| to.to_owned(), |to| format!("{to}$request_uri"));
            out.whole = Some(redirect(d, code, &url, imp));
            break;
        }
        let x = imp.path_regex(pattern).ok().filter(|_| !moved && !all);
        if let Some(x) = x {
            imp.skip(
                at(d),
                text(d),
                &format!("{what} is not converted for some paths: these answer {status} until you add it by hand"),
            );
            out.parts.push((at(d), x, status));
            continue;
        }
        // To another path of this server, which refuses what it refuses.
        if code == Some(301) && to.starts_with('/') {
            imp.skip(
                at(d),
                text(d),
                "a redirect of paths that are not known here is not converted: they go on to what serves this scope",
            );
            continue;
        }
        imp.skip(
            at(d),
            text(d),
            &format!("{what} is not converted, and its paths are not known here: the scope answers {status} until you add it by hand"),
        );
        out.whole = Some(Returned {
            at: at(d),
            action: Action::Respond(status),
            sent: true,
        });
        break;
    }
    out
}

fn ret(r: &Directive, imp: &mut Import) -> Returned {
    let said = r.args.first().map_or("", String::as_str);
    let Ok(code) = said.parse::<u16>() else {
        // Without a status it is a redirect.
        if said.starts_with("http") || said.starts_with("$scheme") {
            return redirect(r, 302, said, imp);
        }
        imp.skip(
            at(r),
            text(r),
            "only return with a status code is converted: it answers 403 until you add it by hand",
        );
        return Returned {
            at: at(r),
            action: Action::Respond(403),
            sent: true,
        };
    };
    let (action, sent) = match (code, r.args.get(1)) {
        (301 | 302 | 303 | 307 | 308, Some(url)) => return redirect(r, code, url, imp),
        (200..=599, None) => (Action::Respond(code), false),
        (200..=599, Some(_)) => {
            imp.skip(
                at(r),
                text(r),
                "the answer's text is not kept: only the status is",
            );
            (Action::Respond(code), false)
        }
        _ => {
            imp.skip(
                at(r),
                text(r),
                "not converted: it answers 503 until you add it by hand",
            );
            (Action::Respond(503), true)
        }
    };
    Returned {
        at: at(r),
        action,
        sent,
    }
}

fn redirect(d: &Directive, code: u16, url: &str, imp: &mut Import) -> Returned {
    let of = |action| Returned {
        at: at(d),
        action,
        sent: true,
    };
    let for_now = !matches!(code, 301 | 308);
    if same_on_https(url) && code != 303 {
        return of(Action::RedirectHttps(code));
    }
    let origin = url.strip_suffix("$request_uri").unwrap_or(url);
    let ok = (origin.starts_with("https://") || origin.starts_with("http://"))
        && !origin.contains('$')
        && origin.splitn(4, '/').nth(3).is_none();
    if ok && url.ends_with("$request_uri") && code != 303 {
        let to = origin.trim_end_matches('/').to_owned();
        return of(Action::Redirect { to, status: code });
    }
    // What stood behind it was never served.
    let status = if for_now { 403 } else { 503 };
    imp.skip(
        at(d),
        text(d),
        &format!("only redirects to another origin with the same path ($request_uri) are converted: it answers {status} until you add it by hand"),
    );
    of(Action::Respond(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `nginx.conf` of Debian and Ubuntu, with a rule for all sites.
    const MAIN: &str = r"user www-data;
worker_processes auto;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 768; }
http {
    sendfile on;
    deny 203.0.113.9;
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
";

    /// It holds no site itself: they are in the files it includes. The
    /// answer says so, with the command that puts all into one file.
    #[test]
    fn a_main_file_that_only_includes_its_sites_says_which_to_give() {
        let refused = |text: &str| read(text).expect_err("there is no site in it");
        let e = refused(MAIN);
        assert!(
            e.contains(
                "cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* > sites.conf"
            ),
            "{e}"
        );
        // Paths from the folder of the main file, and one that is no path:
        // the command is there to be copied into a shell.
        let e = refused(
            r#"http { include sites/*.conf; include "/tmp/$(reboot).conf"; include /srv/a;b; }"#,
        );
        assert!(
            e.contains("cat /etc/nginx/nginx.conf /etc/nginx/sites/*.conf /srv/a > sites.conf"),
            "{e}"
        );
        assert!(!e.contains("reboot"), "{e}");
        // Whether these hold sites or access rules is not known.
        assert!(e.contains("delete their `include` lines"), "{e}");
        assert!(!refused(MAIN).contains("delete"));
        // Nothing is included: nothing to add.
        for text in ["http { gzip on; include mime.types; }", "gzip on;"] {
            let e = refused(text);
            assert!(!e.contains("cat "), "{e}");
        }
    }

    /// The file this command makes is read, and the rules of the main file
    /// are there for every site behind it.
    #[test]
    fn the_main_file_and_its_sites_are_read_as_one() {
        let site = "server { listen 80; server_name a.test; location / { proxy_pass http://127.0.0.1:3000; } }";
        let of = |main: &str| {
            let imp = read(&format!("{main}{site}")).expect("reads");
            assert_eq!(imp.sites.len(), 1);
            assert_eq!(imp.sites[0].hosts, ["a.test"]);
            let l = &imp.sites[0].locations[0];
            assert_eq!(l.mw.deny, ["203.0.113.9"]);
            matches!(l.action, Action::Proxy { .. })
        };
        assert!(of(MAIN));
        // From a folder the assistant does not know: open once the line is
        // deleted, as the message says.
        let line = "include /etc/nginx/sites-enabled/*;";
        assert!(!of(&MAIN.replace(line, "include /srv/sites/*;")));
        assert!(of(&MAIN.replace(line, "")));
    }

    #[test]
    fn header_rules_do_here_what_they_do_there() {
        let of = |pass: &str, rules: &str| {
            let text = format!(
                "upstream app_servers {{ server 10.0.0.1:80; }}\nserver {{ listen 80; server_name s.test; location / {{ {rules} proxy_pass {pass}; }} }}"
            );
            let imp = read(&text).expect("reads");
            let mw = &imp.sites[0].locations[0].mw;
            let list = |m: &BTreeMap<String, String>| {
                let all = m.iter().map(|(k, v)| format!("{k}={v}"));
                all.collect::<Vec<_>>().join(" ")
            };
            let said = imp.skipped.iter().filter(|s| !s.harmless).count();
            (list(&mw.request_headers), list(&mw.response_headers), said)
        };
        let ip = "http://127.0.0.1:9000";
        // The host: as told; the application's own only where it is
        // another site.
        for (pass, rules, host) in [
            (ip, "", ""),
            (ip, "proxy_set_header Host $host;", ""),
            (
                ip,
                "proxy_set_header Host App.Internal;",
                "Host=app.internal",
            ),
            (
                ip,
                "proxy_set_header Host $proxy_host;",
                "Host=127.0.0.1:9000",
            ),
        ] {
            assert_eq!(
                of(pass, rules),
                (host.to_owned(), String::new(), 0),
                "{pass} {rules}"
            );
        }
        let http = of("http://other.test/x", "");
        assert_eq!(http, (String::new(), String::new(), 1), "reported");
        // (Reported once: the certificate is checked here.)
        assert_eq!(of("https://other.test/x", "").0, "Host=other.test");
        assert_eq!(of("https://other.test:8443", "").0, "Host=other.test:8443");
        assert_eq!(of("https://app_servers", "").0, "");
        assert_eq!(
            of("https://other.test", "proxy_set_header Host $http_host;").0,
            ""
        );
        let own = of("http://app_servers", "proxy_set_header Host $proxy_host;");
        assert_eq!(
            own,
            (String::new(), String::new(), 1),
            "not a name to ask for"
        );
        let rules = r#"proxy_set_header X-A 1; proxy_set_header x-a 2; proxy_set_header Accept-Encoding "";
            add_header Set-Cookie "a=b"; add_header X-Frame-Options DENY;"#;
        assert_eq!(
            of(ip, rules),
            (
                "Accept-Encoding= X-A=1, 2".into(),
                "+Set-Cookie=a=b X-Frame-Options=DENY".into(),
                0
            ),
            "both lines are sent"
        );
        // Two policies hold together; of two sign-ins one can be sent.
        let rules = r#"add_header Content-Security-Policy "default-src 'self'" always;
            add_header content-security-policy "frame-ancestors 'none'" always;
            proxy_set_header Authorization a; proxy_set_header Authorization b;"#;
        assert_eq!(
            of(ip, rules),
            (
                "Authorization=b".into(),
                "+Content-Security-Policy=default-src 'self', frame-ancestors 'none'".into(),
                1
            )
        );
        // What NGINX would have written over is not left to the visitor.
        for (rules, sent, said) in [
            ("proxy_set_header X-User $remote_user;", "X-User=", 1),
            (
                "proxy_set_header X-Id $request_id; proxy_set_header X-Id 7;",
                "X-Id=7",
                1,
            ),
            (
                "proxy_set_header X-Id 7; proxy_set_header X-Id $request_id;",
                "X-Id=7",
                1,
            ),
            ("proxy_set_header X-Id $http_x_id;", "", 0),
            ("proxy_set_header X-Id ${http_x_id};", "", 0),
            ("proxy_set_header X-Id a-$http_x_id;", "", 1),
            ("proxy_set_header X-Real-IP $remote_addr;", "", 0),
        ] {
            assert_eq!(of(ip, rules), (sent.into(), String::new(), said), "{rules}");
        }
        // NGINX leaves these off errors, so nobody stores one for long.
        for (rules, said) in [
            ("add_header Cache-Control max-age=60;", 1),
            ("add_header Cache-Control max-age=60 always;", 0),
            ("add_header Cache-Control no-store;", 0),
            ("add_header X-A 1;", 0),
        ] {
            assert_eq!(of(ip, rules).2, said, "{rules}");
        }
        // The application's own rules hold beside these.
        let rules = "add_header Content-Security-Policy upgrade-insecure-requests; add_header cache-control public;";
        let want = "+Content-Security-Policy=upgrade-insecure-requests +cache-control=public";
        assert_eq!(of(ip, rules).1, want);
        let own = "proxy_hide_header Cache-Control; add_header Cache-Control public;";
        assert_eq!(of(ip, own).1, "Cache-Control=public");
        // Hidden: the application's value goes, the configuration's stays.
        let rules = r#"proxy_hide_header X-Powered-By; proxy_hide_header set-cookie; proxy_hide_header Date2;
            add_header Set-Cookie "a=b"; add_header Date2 ""; add_header Vary "";"#;
        let want = "Date2= X-Powered-By= set-cookie=a=b";
        assert_eq!(of(ip, rules), (String::new(), want.into(), 0));
        let (_, set, said) = of(
            ip,
            "add_header Link a; add_header link b; add_header Trailer c;",
        );
        assert_eq!((set.as_str(), said), ("+Link=a, b", 1));
    }

    #[test]
    fn the_header_lines_of_a_level_replace_those_above_it() {
        let text = r#"add_header X-Http 1;
            server { listen 80; server_name s.test;
                proxy_set_header Authorization "Basic c2VjcmV0"; proxy_set_header Host inner.test;
                add_header X-Server 1; proxy_hide_header X-App;
                location / { proxy_pass http://127.0.0.1:1; }
                location /own { proxy_set_header X-Own 1; add_header X-Own 1; proxy_pass http://127.0.0.1:2;
                    location /own/in { proxy_pass http://127.0.0.1:3; } }
                location /none { add_header X-None ""; proxy_hide_header X-Other; proxy_pass http://127.0.0.1:4; }
            }"#;
        let imp = read(text).expect("reads");
        let of = |prefix: &str| {
            let l = imp.sites[0].locations.iter().find(|l| l.prefix == prefix);
            let mw = &l.unwrap_or_else(|| panic!("{prefix}")).mw;
            let names =
                |m: &BTreeMap<String, String>| m.keys().cloned().collect::<Vec<_>>().join(" ");
            (names(&mw.request_headers), names(&mw.response_headers))
        };
        let own = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(of("/"), own("Authorization Host", "X-App X-Server"));
        assert_eq!(of("/own"), own("X-Own", "X-App X-Own"));
        assert_eq!(of("/own/in"), own("X-Own", "X-App X-Own"));
        assert_eq!(of("/none"), own("Authorization Host", "X-Other"));
        // The name of one application is not asked of another, and
        // `proxy_params` takes the place of the lines above too.
        let text = r#"server { listen 80; server_name s.test; proxy_set_header Authorization "Basic c2VjcmV0";
                location /a/ { proxy_set_header Host $proxy_host; proxy_pass http://10.0.0.1:81;
                    location /a/b/ { proxy_pass http://10.0.0.2:82; }
                    location /a/c/ { include proxy_params; proxy_pass http://10.0.0.3:83; } }
                location /x/ { proxy_pass https://one.test;
                    location /x/y/ { proxy_pass https://two.test; }
                    location /x/z/ { include /etc/nginx/proxy_params; proxy_pass https://three.test; }
                    location /x/w/ { proxy_pass http://10.0.0.4:84; } }
            }"#;
        let imp = read(text).expect("reads");
        for (prefix, want) in [
            ("/a", "Host=10.0.0.1:81"),
            ("/a/b", "Host=10.0.0.2:82"),
            ("/a/c", ""),
            ("/x", "Authorization=Basic c2VjcmV0 Host=one.test"),
            ("/x/y", "Authorization=Basic c2VjcmV0 Host=two.test"),
            ("/x/z", ""),
            ("/x/w", "Authorization=Basic c2VjcmV0"),
        ] {
            let l = imp.sites[0].locations.iter().find(|l| l.prefix == prefix);
            let mw = &l.unwrap_or_else(|| panic!("{prefix}")).mw;
            let got: Vec<_> =
                (mw.request_headers.iter().map(|(k, v)| format!("{k}={v}"))).collect();
            assert_eq!(got.join(" "), want, "{prefix}");
        }
    }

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

    /// NGINX takes the modifier of a location with or without a space behind
    /// it. A location that was not read was left out, and what it refuses was
    /// served by a broader one.
    #[test]
    fn a_modifier_may_stand_right_at_the_path_of_a_location() {
        let served = |lines: &str, path: &str| {
            let text = format!(
                "server {{ listen 80; server_name s.test; {lines}
                   location / {{ proxy_pass http://10.0.0.1:80; }} }}"
            );
            crate::migrate::answer(crate::migrate::Source::Nginx, &text, "s.test", path)
        };
        for (location, refused, open) in [
            ("=/a", "/a", "/a/b"),
            ("^~/a/", "/a/b", "/b"),
            ("~^/a", "/ab", "/b/a"),
            (r"~*\.bak$", "/x.BAK", "/x.bak/y"),
            (r"~\.bak$", "/x.bak", "/x.BAK"),
            ("/~a/", "/~a/b", "/a"),
        ] {
            let lines = format!("location {location} {{ deny all; }}");
            assert_eq!(served(&lines, refused), "403", "{location}");
            assert_eq!(served(&lines, open), "open", "{location}");
        }
        // One inside another, and one that only answers.
        let nested =
            "location /a/ { location ~^/a/b { deny all; } proxy_pass http://10.0.0.1:80; }";
        assert_eq!(served(nested, "/a/b"), "403");
        assert_eq!(served("location =/a { return 404; }", "/a"), "404");
        // One that cannot be read closes the server where it refuses.
        for location in ["\"\"", "~ ^/my files/", "~~ ^/a", ""] {
            let lines = format!("location {location} {{ deny all; }}");
            assert_eq!(served(&lines, "/x"), "403", "{location}");
            let lines = format!("location {location} {{ expires 1h; }}");
            assert_eq!(served(&lines, "/x"), "open", "{location}");
        }
    }

    #[test]
    fn words_are_read_as_nginx_reads_them() {
        let word = |written: &str| {
            let lines = parse(&format!("location {written} {{ a; }} b;")).expect(written);
            assert_eq!(lines.len(), 2, "{written}: {lines:?}");
            lines[0].args.join("|")
        };
        // A backslash goes before a quote mark and before another one, in
        // quotes or not, and stays before anything else.
        for (written, read) in [
            (r#""^/\d{2}/\w+\.php$""#, r"^/\d{2}/\w+\.php$"),
            (r"'^/\$meta'", r"^/\$meta"),
            (r"^/\d+\.php$", r"^/\d+\.php$"),
            (r"^/a\\.env", r"^/a\.env"),
            (r"'^/a\\.env'", r"^/a\.env"),
            (r"^/a\\\.env", r"^/a\\.env"),
            (r#"/a\"b"#, "/a\"b"),
            (r#""/a\"b\'c""#, "/a\"b'c"),
            (r"'/a\'b'", "/a'b"),
            (r"/a\tb\rc\nd", "/a\tb\rc\nd"),
            // What it stands before does not end the word.
            (r"^/my\ files/", r"^/my\ files/"),
            (r"^/a\;b\{2\}", r"^/a\;b\{2\}"),
            (r"\.env$", r"\.env$"),
            // These end none, or only without a `$` before them.
            ("/a}b", "/a}b"),
            ("/a\"b'c#d", "/a\"b'c#d"),
            ("/${a}b$c", "/${a}b$c"),
            ("/a\u{a0}b", "/a\u{a0}b"),
            ("a\tb\r\nc", "a|b|c"),
        ] {
            assert_eq!(word(written), read, "{written}");
        }
        // Lines are counted wherever they end.
        let lines = parse("a 'x\ny\\\nz'\n\\\nb;\nc;").expect("reads");
        assert_eq!((lines[0].line, lines[1].line), (1, 6));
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
        assert!(
            matches!(&api.action, Action::Proxy { rewrite: Some(w), .. } if w.to_string() == "/")
        );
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
                acme: None,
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
                let key = if let Some(x) = &l.regex {
                    format!("~{x}")
                } else if l.exact {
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
        // …proxied ones would pass them on: also where the expression is one
        // the gateway does not have.
        let imp = one(
            r#"server { listen 80; server_name s.test; location / { proxy_pass http://127.0.0.1:9000; }
                location ~ /\.env { deny all; } }"#,
        );
        let r = routes(&imp);
        assert!(matches!(r["/"], Action::Proxy { .. }));
        assert_eq!(r[r"~/\.env"], Action::Respond(403));
        let imp = one(
            r#"server { listen 80; server_name s.test; location / { proxy_pass http://127.0.0.1:9000; }
                location ~ /\.(?!well-known) { deny all; } }"#,
        );
        assert_eq!(routes(&imp)["/"], Action::Respond(403));
        // A regex that only sets headers changes nothing.
        let imp = one(
            r#"server { listen 80; server_name s.test; root /srv/site; location ~* \.(js|css)$ { expires 30d; } }"#,
        );
        assert!(matches!(routes(&imp)["/"], Action::Static { .. }));
    }

    /// Path or expression, priority and action of every route, highest first.
    fn order(imp: &Import) -> Vec<(String, i32, String)> {
        let mut all: Vec<_> = imp.sites[0]
            .locations
            .iter()
            .map(|l| {
                let what = match &l.action {
                    Action::Proxy { group, .. } => imp
                        .groups
                        .iter()
                        .find(|g| g.name == *group)
                        .map(|g| g.targets[0].0.clone())
                        .unwrap_or_default(),
                    Action::Respond(s) => s.to_string(),
                    Action::Static { .. } => "files".into(),
                    other => format!("{other:?}"),
                };
                (
                    l.regex.clone().unwrap_or_else(|| l.prefix.clone()),
                    l.priority,
                    what,
                )
            })
            .collect();
        all.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.len().cmp(&a.0.len())));
        all
    }

    #[test]
    fn regex_locations_keep_the_order_nginx_has() {
        let imp = one(r#"server { listen 80; server_name s.test;
                location / { proxy_pass http://10.0.0.1:80; }
                location /api/ { proxy_pass http://10.0.0.2:80; }
                location ~ ^/api/v[0-9]+/ { proxy_pass http://10.0.0.3:80; }
                location ~* \.(PNG|jpg)$ { proxy_pass http://10.0.0.4:80; }
                location ^~ /assets/ { proxy_pass http://10.0.0.5:80; }
                location = /api/v1/ping { return 204; } }"#);
        let all = order(&imp);
        let all: Vec<_> = all
            .iter()
            .map(|(p, n, a)| (p.as_str(), *n, a.as_str()))
            .collect();
        assert_eq!(
            all,
            [
                ("/api/v1/ping", 3, "204"),
                ("/assets", 3, "10.0.0.5:80"),
                ("^/api/v[0-9]+/", 2, "10.0.0.3:80"),
                (r"(?i)\.(PNG|jpg)$", 1, "10.0.0.4:80"),
                ("/api", 0, "10.0.0.2:80"),
                ("/", 0, "10.0.0.1:80"),
            ]
        );
        // `/a/b/` brings the expressions back below `^~ /a/`: no priority
        // can say so, and one that refuses closes the server.
        let imp = one(r#"server { listen 80; server_name s.test;
                location ^~ /a/ { proxy_pass http://10.0.0.1:80; }
                location /a/b/ { proxy_pass http://10.0.0.1:80; }
                location ~ secret { deny all; } }"#);
        assert!(
            order(&imp).iter().all(|r| r.2 == "403"),
            "{:?}",
            order(&imp)
        );
    }

    #[test]
    fn what_an_expression_handles_is_never_sent_as_a_file() {
        // The index and the fallback go to the application in NGINX.
        for server in [
            r"index index.php index.html; location ~ \.php$ { proxy_pass http://10.0.0.1:80; }",
            r"location / { try_files $uri /app.php; } location ~ \.php$ { proxy_pass http://10.0.0.1:80; }",
            r#"index index.html; location ~ \.html$ { auth_request /ask; root /srv; }"#,
        ] {
            let imp = one(&format!(
                "server {{ listen 80; server_name s.test; root /srv; {server} }}"
            ));
            assert_eq!(routes(&imp)["/"], Action::Respond(403), "{server}");
        }
        let imp = one(
            r"server { listen 80; server_name s.test; root /srv; index index.html;
                location ~ ^/api/ { proxy_pass http://10.0.0.1:80; } }",
        );
        assert!(matches!(routes(&imp)["/"], Action::Static { .. }));
        // A restriction NGINX looks at before the expressions covers names
        // that begin with it (/private.php).
        let imp = one(
            r"server { listen 80; server_name s.test; location ^~ /private { deny all; }
                location ~ \.php$ { proxy_pass http://10.0.0.1:80; } }",
        );
        for closed in ["/private", "/private/x.php", "/private.php"] {
            assert_eq!(at_path(&imp, closed), Action::Respond(403), "{closed}");
        }
        assert!(matches!(at_path(&imp, "/x.php"), Action::Proxy { .. }));
    }

    #[test]
    fn a_restricted_location_without_an_action_is_not_served_by_another() {
        for location in [
            "location ~ ^/admin { allow 10.0.0.0/8; deny all; try_files $uri @app; }",
            "location ~ ^/admin { allow 10.0.0.0/8; deny all; }",
            "location ~ ^/admin { deny 10.0.0.1; }",
            "location /admin/ { allow 10.0.0.0/8; deny all; try_files $uri @app; }",
            "location /admin/ { deny 10.0.0.1; }",
            "location = /admin { allow 10.0.0.0/8; deny all; }",
        ] {
            let imp = one(&format!(
                "server {{ listen 80; server_name s.test;
                    location / {{ proxy_pass http://10.0.0.1:80; }} {location}
                    location @app {{ proxy_pass http://10.0.0.1:80; }} }}"
            ));
            let all = order(&imp);
            assert_eq!(all.len(), 2, "{location}: {all:?}");
            assert_eq!(all[0].2, "403", "{location}: {all:?}");
            assert_eq!(all[1].2, "10.0.0.1:80", "{location}: {all:?}");
            assert!(
                imp.skipped
                    .iter()
                    .any(|s| s.reason.contains("answers 403 to everybody")),
                "{location}"
            );
        }
        // A list of the whole server does not close the site over a
        // location that only sets a header.
        let imp = one(
            "server { listen 80; server_name s.test; allow 10.0.0.0/8; deny all;
                location / { proxy_pass http://10.0.0.1:80; }
                location /img { expires 1d; } }",
        );
        let r = routes(&imp);
        assert_eq!(r["/img"], Action::Respond(403));
        assert!(matches!(r["/"], Action::Proxy { .. }));
    }

    /// A site that lets everybody in on `/` and in which `location` has
    /// `/adm/x`, and what both get.
    fn beside_an_open_site(server: &str, location: &str) -> (Action, Action) {
        let imp = one(&format!(
            "server {{ listen 80; server_name s.test; {server}
                location / {{ proxy_pass http://10.0.0.1:80; auth_basic off; allow all; }}
                {location} }}"
        ));
        (at_path(&imp, "/"), at_path(&imp, "/adm/x"))
    }

    /// What the one site of `imp` has at `path`.
    fn at_path(imp: &Import, path: &str) -> Action {
        let mut locs: Vec<_> = imp.sites.iter().flat_map(|s| &s.locations).collect();
        let regex = |l: &Location| l.regex.is_some();
        locs.sort_by_key(|l| std::cmp::Reverse((l.priority, regex(l), l.prefix.len())));
        locs.iter()
            .find(|l| {
                within((&l.prefix, l.exact), (path, true))
                    && l.regex.as_ref().is_none_or(|x| {
                        ployrix_gateway_config::path_regex::PathRegex::new(x)
                            .expect("expression")
                            .is_match(path)
                    })
            })
            .map_or(Action::Respond(404), |l| l.action.clone())
    }

    #[test]
    fn protection_the_assistant_does_not_know_closes_its_scope() {
        let app = "proxy_pass http://10.0.0.1:80;";
        for protected in [
            "auth_ldap Closed; auth_ldap_servers main;",
            "auth_pam Closed; auth_pam_service_name nginx;",
            "auth_digest Closed;",
            "auth_gss on;",
            "auth_oidc idp;",
            "js_access main.check;",
            "access_by_lua_file /etc/nginx/a.lua;",
            "rewrite_by_lua_file /etc/nginx/a.lua;",
            "modsecurity on; modsecurity_rules_file /etc/modsecurity.conf;",
            "some_module_of_ours on;",
            "if ($cookie_auth != abc) { return 302 https://login.test/; }",
            "if ($signed_in = 0) { rewrite ^ /login redirect; }",
        ] {
            for location in [
                format!("location /adm/ {{ {protected} {app} }}"),
                format!("location /adm/ {{ {protected} }}"),
                format!("location ~ ^/adm {{ {protected} {app} }}"),
            ] {
                let (open, closed) = beside_an_open_site("", &location);
                assert_eq!(closed, Action::Respond(403), "{location}");
                assert!(matches!(open, Action::Proxy { .. }), "{location}");
            }
            // An expression that cannot be converted may match any path.
            let location = format!("location ~ ^/(?!pub)adm {{ {protected} {app} }}");
            let both = beside_an_open_site("", &location);
            assert_eq!(
                both,
                (Action::Respond(403), Action::Respond(403)),
                "{location}"
            );
        }
        // Handlers that are not converted leave nothing to another route.
        for handler in [
            "js_content main.app;",
            "content_by_lua_file a.lua;",
            "redis_pass r;",
        ] {
            let (open, closed) =
                beside_an_open_site("", &format!("location /adm/ {{ {handler} }}"));
            assert_eq!(closed, Action::Respond(503), "{handler}");
            assert!(matches!(open, Action::Proxy { .. }), "{handler}");
        }
        // What refuses nobody closes nothing, nor does what is switched off.
        for harmless in [
            "expires 1d; add_header X-A b; more_set_headers 'Server: x'; brotli on;",
            "header_filter_by_lua_file a.lua; js_header_filter main.f; error_page 404 /404.html;",
            "gzip on; proxy_cache zone; proxy_set_header Host $host; proxy_ssl_server_name on;",
            "limit_conn perip 10; limit_rate 1m; client_max_body_size 1g; types { a/b c; }",
            "if ($scheme != http) { return 301 https://$host$request_uri; }",
            "if ($host = www.s.test) { return 301 https://s.test$request_uri; }",
            "if (!-e $request_filename) { rewrite ^(.*)$ /index.html last; }",
            "if ($request_uri ~ ^/old$) { return 301 /new; }",
            "modsecurity off; auth_ldap off;",
        ] {
            for at in ["/adm/", "~ ^/adm"] {
                let location = format!("location {at} {{ {harmless} {app} }}");
                let (_, got) = beside_an_open_site("", &location);
                assert!(matches!(got, Action::Proxy { .. }), "{location}: {got:?}");
            }
        }
        // At the server, and lifted where it is switched off.
        let got = beside_an_open_site(
            "auth_ldap Closed;",
            "location /adm/ { auth_ldap off; proxy_pass http://10.0.0.1:80; }",
        );
        assert_eq!(got.0, Action::Respond(403));
        assert!(matches!(got.1, Action::Proxy { .. }));
    }

    #[test]
    fn only_the_http_block_is_about_requests() {
        let imp = one(
            "load_module modules/x.so; include /etc/nginx/modules-enabled/*.conf; our_core on;
             http { include /etc/nginx/mime.types; include /etc/nginx/conf.d/*.conf;
               server { listen 80; server_name s.test; location / { proxy_pass http://10.0.0.1:80; } } }",
        );
        assert!(matches!(routes(&imp)["/"], Action::Proxy { .. }));
        let imp = one(
            "http { our_guard on;
               server { listen 80; server_name s.test; location / { proxy_pass http://10.0.0.1:80; } } }",
        );
        assert_eq!(routes(&imp)["/"], Action::Respond(403));
    }

    #[test]
    fn a_rule_of_the_server_is_kept_by_whatever_serves_the_path() {
        let list = "allow 10.0.0.0/8; deny all;";
        let app = "proxy_pass http://10.0.0.1:80;";
        for (server, location) in [
            // Lifted on `/`, in force for the location that is not converted.
            (list, format!("location ~ ^/(?!pub)adm {{ {app} }}")),
            (
                "auth_basic x;",
                format!("location ~ ^/(?!pub)adm {{ {app} }}"),
            ),
            (
                list,
                "location ~ \\.php$ { fastcgi_pass 127.0.0.1:9000; }".to_owned(),
            ),
            (
                list,
                format!("location /a {{ {app} location ~ ^/adm {{ {list} {app} }} }}"),
            ),
        ] {
            let got = beside_an_open_site(server, &location);
            assert_eq!(got.0, Action::Respond(403), "{server} {location}");
            assert_eq!(got.1, Action::Respond(403), "{server} {location}");
        }
        // Names that begin with a location's are the route's beside it.
        for location in [
            format!("location /admin {{ {app} }}"),
            format!("location /admin {{ {list} {app} }}"),
        ] {
            let got = beside_an_open_site(list, &location);
            assert_eq!(got.0, Action::Respond(403), "{location}");
        }
        // The same rule everywhere: nothing to close.
        for location in [
            format!("location ~ ^/(?!pub)adm {{ {app} }}"),
            format!("location /admin {{ {app} }}"),
            "location ~ \\.php$ { fastcgi_pass 127.0.0.1:9000; }".to_owned(),
        ] {
            let imp = one(&format!(
                "server {{ listen 80; server_name s.test; {list} location / {{ {app} }} {location} }}"
            ));
            let root = imp.sites[0]
                .locations
                .iter()
                .find(|l| l.prefix == "/" && l.regex.is_none())
                .expect("root");
            assert!(matches!(root.action, Action::Proxy { .. }), "{location}");
            assert_eq!(root.mw.allow, ["10.0.0.0/8"]);
        }
        // A limit alone, of a location something unknown serves.
        let imp = one("limit_req_zone $binary_remote_addr zone=z:1m rate=1r/m;
             server { listen 80; server_name s.test; location / { proxy_pass http://10.0.0.1:80; }
               location /login/ { limit_req zone=z; try_files $uri @app; } }");
        assert_eq!(routes(&imp)["/login"], Action::Respond(403));
    }

    #[test]
    fn address_lists_behind_a_balancer_are_not_compared_with_its_address() {
        let real_ip = "set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For;";
        for rule in ["allow 10.0.0.0/8; deny all;", "deny 203.0.113.9;"] {
            let location = format!("location /adm/ {{ {rule} proxy_pass http://10.0.0.1:80; }}");
            let got = beside_an_open_site(real_ip, &location);
            assert_eq!(got.1, Action::Respond(403), "{rule}");
            assert!(matches!(got.0, Action::Proxy { .. }), "{rule}");
        }
    }

    #[test]
    fn one_server_of_a_name_is_converted() {
        let hosts = |text: &str| -> Vec<(String, bool, Vec<String>)> {
            one(text)
                .sites
                .iter()
                .flat_map(|s| {
                    let paths: Vec<_> = s
                        .locations
                        .iter()
                        .map(|l| l.prefix.clone())
                        .filter(|p| p != "/")
                        .collect();
                    s.hosts
                        .iter()
                        .map(move |h| (h.clone(), s.tls, paths.clone()))
                })
                .collect()
        };
        let server = |listen: &str, names: &str, path: &str| {
            format!(
                "server {{ listen {listen}; server_name {names};
                   location {path} {{ proxy_pass http://10.0.0.1:80; }} }}"
            )
        };
        let got = |a: String, b: String| hosts(&(a + &b));
        let want = |h: &str, tls: bool, p: &str| (h.to_owned(), tls, vec![p.to_owned()]);
        for (a, b) in [
            ("8080", "80"),
            ("127.0.0.1:80", "80"),
            ("127.0.0.1:80", "[::]:80"),
            ("10.0.0.1:8080", "10.0.0.1"),
        ] {
            let first = server(a, "s.test other.test", "/open/");
            let second = server(b, "S.test", "/closed/");
            let expected = [
                want("other.test", false, "/open"),
                want("S.test", false, "/closed"),
            ];
            assert_eq!(got(first.clone(), second.clone()), expected, "{a} {b}");
            let expected = [
                want("S.test", false, "/closed"),
                want("other.test", false, "/open"),
            ];
            assert_eq!(got(second, first), expected, "{b} {a}");
        }
        // NGINX ignores the second server of a name on the same port.
        assert_eq!(
            got(server("80", "s.test", "/a/"), server("80", "s.test", "/b/")),
            [want("s.test", false, "/a")]
        );
        // Plain and HTTPS are two servers of one name.
        assert_eq!(
            got(
                server("443 ssl", "s.test", "/a/"),
                server("80", "s.test", "/b/")
            ),
            [want("s.test", true, "/a"), want("s.test", false, "/b")]
        );
        assert_eq!(
            hosts(
                "server { listen 80; listen 8443 ssl; server_name s.test; location /a/ { proxy_pass http://10.0.0.1:80; } }
                 server { listen 8080; listen 443 ssl; server_name s.test; location /b/ { proxy_pass http://10.0.0.1:80; } }"
            ),
            [want("s.test", false, "/a"), want("s.test", true, "/b")]
        );
    }

    /// NGINX goes by the address first, and the gateway serves a name on
    /// every address: it is said where another server has the visitors of
    /// some address and lets none of them in.
    #[test]
    fn a_name_that_is_refused_at_some_address_is_named() {
        const APP: &str = "location / { proxy_pass http://10.0.0.1:80; }";
        const AWAY: &str = "return 301 https://$host$request_uri;";
        let said = |own: &str, other: &str| {
            let text =
                format!("server {{ server_name s.test; {own} {APP} }}\nserver {{ {other} }}");
            let named: Vec<(String, String)> = (one(&text).skipped.into_iter())
                .filter(|s| !s.harmless && s.reason.contains("on every address alike"))
                .map(|s| (s.at, s.what))
                .collect();
            assert!(named.len() < 2, "{text}: {named:?}");
            named.into_iter().next()
        };
        let six = "listen [::]:80;";
        let four = "listen 80;";
        let both = "listen 80; listen [::]:80;";
        for (own, other) in [
            (six, format!("{four} server_name _; return 403;")),
            (six, format!("{four} server_name _; {AWAY}")),
            (six, format!("{four} deny all; {APP}")),
            (six, format!("{four} server_name d.test; {AWAY}")),
            // Certbot's, for other names than its own.
            (four, format!("{both} server_name d.test; if ($host = d.test) {{ {AWAY} }} return 404;")),
            (four, format!("{both} return 444;")),
            (four, "listen 10.0.0.6; auth_basic x;".to_owned() + APP),
            (both, "listen 10.0.0.6:80; return 403;".to_owned()),
            (four, format!("{six} server_name *.test; return 403;")),
            ("listen [::]:80 ipv6only=off;", "listen 10.0.0.6:80; return 403;".to_owned()),
            (
                "listen 443 ssl;",
                "listen 443 ssl default_server; listen [::]:443 ssl default_server; ssl_reject_handshake on;".to_owned(),
            ),
        ] {
            let named = said(own, &other);
            assert_eq!(named, Some(("line 2".into(), "s.test".into())), "{own} {other}");
        }
        for (own, other) in [
            // It is there as well, or nobody else is.
            (both, format!("{both} return 403;")),
            ("listen [::]:80 ipv6only=off;", format!("{six} return 403;")),
            (six, "listen 8080; return 403;".to_owned()),
            (
                four,
                "listen [::]:443 ssl; ssl_reject_handshake on;".to_owned(),
            ),
            // Another site, or the page of a new installation.
            (four, format!("{both} server_name d.test; {APP}")),
            (
                four,
                format!("{both} root /srv; location / {{ try_files $uri $uri/ =404; }}"),
            ),
            // Only programs on this machine come by it.
            (four, "listen 127.0.0.1:80; return 403;".to_owned()),
            // It is said already that only one of them is converted.
            (four, format!("{six} server_name s.test; return 403;")),
            // It lets nobody in itself.
            ("listen [::]:80; return 403;", format!("{four} return 403;")),
            ("listen 10.0.0.6:80;", format!("{four} return 403;")),
        ] {
            assert_eq!(said(own, &other), None, "{own} {other}");
        }
        // The first there answers for other names, unless another says so.
        let first = |flag: &str| {
            let text = format!(
                "server {{ server_name a.test b.test; listen 80; {APP} }}
                 server {{ server_name c.test; listen [::]:80; {APP} }}
                 server {{ listen [::]:80 {flag}; return 403; }}"
            );
            let all = one(&text).skipped;
            let here = all
                .iter()
                .filter(|s| s.reason.contains("on every address alike"));
            here.map(|s| s.what.clone()).collect::<Vec<_>>()
        };
        assert!(first("").is_empty());
        for flag in ["default_server", "default"] {
            assert_eq!(first(flag), ["a.test, b.test"], "{flag}");
        }
    }

    #[test]
    fn a_refused_prefix_leaves_a_folder_of_its_own_name_alone() {
        const P: &str = "proxy_pass http://127.0.0.1:9000;";
        for locations in [
            format!("location /adm {{ deny all; }} location /adm/ {{ {P} }}"),
            format!("location /adm {{ deny all; location /adm/ {{ allow all; {P} }} }}"),
            format!("location ^~ /adm {{ return 403; }} location ^~ /adm/ {{ {P} }}"),
        ] {
            let imp = one(&format!(
                "server {{ listen 80; server_name a.test; location / {{ {P} }} {locations} }}"
            ));
            for path in ["/adm.php", "/admx/y"] {
                assert_eq!(
                    at_path(&imp, path),
                    Action::Respond(403),
                    "{locations} {path}"
                );
            }
            for path in ["/adm/x", "/adm/", "/x"] {
                let got = at_path(&imp, path);
                assert!(
                    matches!(got, Action::Proxy { .. }),
                    "{locations} {path}: {got:?}"
                );
            }
        }
    }

    #[test]
    fn a_refused_prefix_without_a_slash_refuses_names_that_go_on() {
        let imp = one(r#"server { listen 80; server_name a.test;
                location / { proxy_pass http://127.0.0.1:9000; }
                location /xmlrpc.php { deny all; }
                location /adm { return 404; }
                location /own { allow 10.0.0.0/8; deny all; try_files $uri @app; } }"#);
        for (path, status) in [
            ("/xmlrpc.php", 403),
            ("/xmlrpc.php/x", 403),
            ("/xmlrpc.php5", 403),
            ("/adm.php", 404),
            ("/adm/x", 404),
            ("/own.php", 403),
        ] {
            assert_eq!(at_path(&imp, path), Action::Respond(status), "{path}");
        }
        for path in ["/", "/x", "/ad", "/a/adm.php"] {
            let got = at_path(&imp, path);
            assert!(matches!(got, Action::Proxy { .. }), "{path}: {got:?}");
        }
    }

    #[test]
    fn a_restricted_prefix_without_a_slash_closes_its_parent() {
        let imp = one(
            r#"server { listen 80; server_name a.test; location / { proxy_pass http://127.0.0.1:9000; }
                location /admin { allow 10.0.0.0/8; deny all; proxy_pass http://127.0.0.1:9000; }
                location /files/private { deny 10.0.0.1; proxy_pass http://127.0.0.1:9000; }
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
        let t = super::super::worked();
        let r = read(&text);
        assert!(
            (super::super::worked() - t) < std::time::Duration::from_secs(5),
            "{:?}",
            (super::super::worked() - t)
        );
        let imp = r.expect("read");
        assert!(imp.groups.len() >= 1000, "{}", imp.groups.len());
    }

    /// What the gateway answers for each host and path once `conf` is
    /// imported, held against what is expected.
    fn answers(conf: &str, expected: &[(&str, &str, &str)]) {
        for (host, path, want) in expected {
            let got = super::super::answer(super::super::Source::Nginx, conf, host, path);
            assert_eq!(got, *want, "{host}{path} of {conf}");
        }
    }

    #[test]
    fn a_name_beside_a_wildcard_keeps_its_own_server() {
        const APP: &str = "proxy_pass http://10.0.0.1:80;";
        const FEW: &str = "allow 10.0.0.0/8; deny all;";
        let server = |port: &str, name: &str, body: &str| {
            format!("server {{ listen {port}; server_name {name}; {body} }}\n")
        };
        let open = format!("location / {{ {APP} }}");
        let wild = server("80", "*.s.test", &open);
        // Its server refuses everybody, or some, or has nothing for a path:
        // the wildcard's does not take over.
        for body in ["deny all;", "return 444;", "ssl_reject_handshake on;", ""] {
            let conf = server("80", "a.s.test", body) + &wild;
            let got = super::super::answer(super::super::Source::Nginx, &conf, "a.s.test", "/x");
            assert!(
                ["403", "404", "444"].contains(&got.as_str()),
                "{body}: {got}"
            );
            answers(&conf, &[("b.s.test", "/x", "open")]);
        }
        let part = server("80", "a.s.test", &format!("location /app/ {{ {APP} }}"));
        answers(
            &(part + &wild),
            &[
                ("a.s.test", "/app/x", "open"),
                ("a.s.test", "/x", "404"),
                ("b.s.test", "/x", "open"),
            ],
        );
        // On port 80 the wildcard's server answers for a name another has
        // on a port of its own only.
        let few = server("80", "*.s.test", &format!("deny all; {open}"));
        let conf = few + &server("8080", "a.s.test", &open);
        answers(
            &conf,
            &[("a.s.test", "/x", "403"), ("b.s.test", "/x", "403")],
        );
        // In NGINX a wildcard is about names below those too.
        let few = server("80", "*.s.test", &format!("{FEW} {open}"));
        let conf = few + &server("8080", "a.b.s.test", &open);
        answers(&conf, &[("a.b.s.test", "/x", "none")]);
    }

    #[test]
    fn locations_have_the_order_nginx_gives_them() {
        let one = |body: &str| format!("server {{ listen 80; server_name a.test; {body} }}");
        const P: &str = "proxy_pass http://10.0.0.1;";
        // Nested, the path of the parent is the nested one's.
        let nested = format!("location /adm/ {{ {P} location /adm/ {{ deny all; {P} }} }}");
        answers(&one(&nested), &[("a.test", "/adm", "403")]);
        // To a nested folder that hands requests on NGINX redirects.
        let to = format!("location /adm {{ {P} location /adm/ {{ deny all; {P} }} }}");
        answers(
            &one(&to),
            &[("a.test", "/adm", "403"), ("a.test", "/adm/x", "403")],
        );
        let files = format!("location /adm {{ {P} location /adm/ {{ deny all; }} }}");
        answers(
            &one(&files),
            &[("a.test", "/adm", "open"), ("a.test", "/adm/x", "403")],
        );
        // One beside the parent is closer than what is nested in it.
        let beside = format!(
            "location /adm/ok/ {{ deny all; {P} }}
             location /adm/ {{ {P} location /adm/ok/ {{ {P} }} location /adm/ok/x/ {{ {P} }} }}"
        );
        let imp = self::one(&one(&beside));
        let r = routes(&imp);
        assert_eq!(r["/adm/ok"], Action::Respond(403), "{r:?}");
        assert!(!r.contains_key("/adm/ok/x"), "{r:?}");
        // `/adm/` has what is under it, `/adm` the path itself.
        for body in [
            format!("location /adm {{ {P} }} location /adm/ {{ deny all; {P} }}"),
            format!("location /adm/ {{ deny all; {P} }} location /adm {{ {P} }}"),
        ] {
            let imp = self::one(&one(&body));
            let locs = &imp.sites[0].locations;
            let of = |exact: bool| {
                let mut l = locs
                    .iter()
                    .filter(|l| l.prefix == "/adm" && l.exact == exact);
                (l.next().map(|l| l.action.clone()), l.count())
            };
            assert_eq!(of(false), (Some(Action::Respond(403)), 0), "{locs:?}");
            assert!(
                matches!(of(true), (Some(Action::Proxy { .. }), 0)),
                "{locs:?}"
            );
        }
        // An expression comes before the path itself, not before `^~`.
        for (first, open) in [("", false), ("^~ ", true)] {
            let body = format!(
                "location {first}/adm/ {{ {P} }} location {first}/adm {{ {P} }}
                 location ~ ^/adm {{ deny all; {P} }}"
            );
            let imp = self::one(&one(&body));
            let l = imp.sites[0].locations.iter().find(|l| l.exact).cloned();
            let l = l.expect("a route for the path itself");
            assert_eq!(
                matches!(l.action, Action::Proxy { .. }),
                open,
                "{first} {l:?}"
            );
        }
        // Nothing to serve: no broader location has it either.
        let empty = format!("location / {{ {P} }} location /adm/ {{ add_header X-A 1; }}");
        answers(&one(&empty), &[("a.test", "/adm", "404")]);
        let named = format!(
            "location / {{ {P} }} location /adm/ {{ try_files $uri @app; }} location @app {{ {P} }}"
        );
        answers(&one(&named), &[("a.test", "/adm", "503")]);
    }

    #[test]
    fn a_name_with_a_dot_counts_as_one() {
        const P: &str = "location / { proxy_pass http://10.0.0.1; }";
        for first in ["s.test", "*.s.test"] {
            let conf = format!(
                "server {{ listen 80; server_name {first}; }}
                 server {{ listen 80; server_name .s.test b.test; {P} }}"
            );
            let imp = one(&conf);
            let hosts: Vec<_> = imp.sites.iter().flat_map(|s| &s.hosts).collect();
            assert_eq!(hosts, ["b.test"], "{first}");
        }
        // After `*.s.test` it takes `s.test` from later servers too, after
        // `s.test` it leaves `*.s.test` to them.
        for (first, later, kept) in [
            ("*.s.test", "s.test", false),
            ("s.test", "*.s.test", true),
            ("*.s.test", "s.test:8080", true),
        ] {
            let (name, port) = later.split_once(':').unwrap_or((later, "80"));
            let conf = format!(
                "server {{ listen 80; server_name {first}; }}
                 server {{ listen 80; server_name .s.test; {P} }}
                 server {{ listen {port}; server_name {name}; {P} }}"
            );
            let imp = one(&conf);
            let has = imp.sites.iter().any(|s| s.hosts.iter().any(|h| h == name));
            assert_eq!(has, kept, "{first} {later}");
        }
        // Not when they listen on different addresses.
        let conf = format!(
            "server {{ listen 127.0.0.1:80; server_name s.test; {P} }}
             server {{ listen 80; server_name .s.test; {P} }}"
        );
        assert!(
            one(&conf)
                .sites
                .iter()
                .any(|s| s.hosts.contains(&"*.s.test".to_owned()))
        );
    }

    #[test]
    fn a_visitor_sent_to_another_backend_may_be_refused_there() {
        for inside in [
            "proxy_pass http://10.0.0.2:80;",
            "fastcgi_pass unix:/run/php.sock;",
            "rewrite ^ /login last;",
        ] {
            let conf = format!(
                r#"server {{ listen 80; server_name s.test;
                    location / {{ if ($cookie_session = "") {{ {inside} }} proxy_pass http://10.0.0.1:80; }} }}"#
            );
            answers(&conf, &[("s.test", "/x", "403")]);
        }
    }

    #[test]
    fn what_refuses_nobody_closes_nothing() {
        // ACME, and the usual `index` beside a location for assets, which
        // no folder is asked of.
        answers(
            r"acme_issuer le { uri https://acme.test/directory; }
            server { listen 80; server_name s.test; root /srv; index index.php index.html;
                acme_certificate le;
                location / { proxy_pass http://10.0.0.1:80; }
                location = /favicon.ico { access_log off; }
                location ~* \.(js|css|png)$ { expires max; }
                location ~ /\.ht { deny all; } }",
            &[
                ("s.test", "/x", "open"),
                ("s.test", "/a.css", "open"),
                ("s.test", "/favicon.ico", "open"),
                ("s.test", "/.htaccess", "403"),
            ],
        );
        // One that folders are asked of may hand its index to PHP.
        answers(
            r"server { listen 80; server_name s.test; root /srv; index index.php;
                location ~ ^/docs { expires max; }
                location ~ \.php$ { proxy_pass http://10.0.0.1:80; } }",
            &[("s.test", "/docs/", "403")],
        );
    }

    #[test]
    fn long_lists_and_many_locations_are_converted_or_refused_quickly() {
        let started = super::super::worked();
        let mut rules = String::new();
        for i in 0..9_000 {
            rules.push_str(&format!("deny 10.0.{}.{};", i / 256, i % 256));
        }
        // One level with all of them.
        let conf = format!(
            "server {{ listen 80; server_name s.test; {rules} location / {{ proxy_pass http://10.0.0.1:80; }} }}"
        );
        let imp = read(&conf).expect("read");
        assert_eq!(imp.sites[0].locations[0].mw.deny.len(), 9_000);
        // Every location has a copy.
        let mut many = String::new();
        for i in 0..4_000 {
            many.push_str(&format!("location /{i}{{return 200;}}"));
        }
        let conf = format!("server {{ listen 80; server_name s.test; {rules} {many} }}");
        assert!(conf.len() < super::super::MAX_TEXT, "{}", conf.len());
        assert!(read(&conf).is_err() || read(&conf).is_ok_and(|i| i.exhausted()));
        // Each held against every other.
        let mut closed = String::new();
        for i in 0..5_000 {
            closed.push_str(&format!("location /{i}{{deny all;}}"));
        }
        let conf = format!("server {{ listen 80; server_name s.test; {closed} }}");
        let _ = read(&conf);
        let closed = closed.replace("deny all;", "deny ::1;proxy_pass http://a;");
        let conf = format!("server {{ listen 80; server_name s.test; {closed} }}");
        assert!(conf.len() < super::super::MAX_TEXT, "{}", conf.len());
        assert!(read(&conf).is_err() || read(&conf).is_ok_and(|i| i.exhausted()));
        // Each name held against every address where others listen.
        let site = "location / { proxy_pass http://a; }";
        let said = |servers: usize, names: usize, others: usize| {
            let mut conf = String::new();
            for i in 0..servers {
                let names: String = (0..names).map(|n| format!(" n{i}.x{n}")).collect();
                conf.push_str(&format!("server{{server_name{names};{site}}}"));
            }
            for i in 0..others {
                conf.push_str(&format!("server{{listen 10.0.{}.{};}}\n", i / 256, i % 256));
            }
            assert!(conf.len() < super::super::MAX_TEXT, "{}", conf.len());
            let imp = read(&conf).expect("read");
            let about = |s: &&super::super::Skip| s.reason.contains("on every address alike");
            imp.skipped.iter().filter(about).count()
        };
        assert_eq!(said(1_900, 1, 100), 100);
        assert_eq!(said(1, 9_500, 20), 20);
        assert_eq!(said(2_500, 1, 1_500), 1);
        assert_eq!(said(1, 12_000, 1_500), 1);
        // Names with many labels, whose wildcards somebody has or not, one
        // name of many servers, and many ports.
        let deep = |last: &str| format!("{}{last}", "a.".repeat(110));
        let names: String = (0..500)
            .map(|n| format!(" {}", deep(&format!("n{n}.test"))))
            .collect();
        let addresses = |port: u16| -> String {
            (0..390)
                .map(|i| format!("listen 10.0.{}.{}:{port};", i / 256, i % 256))
                .collect()
        };
        let refuses = format!("server{{{}return 403;}}", addresses(80));
        let above: String = (1..100)
            .map(|n| format!(" *.{}test", "a.".repeat(n)))
            .collect();
        let same: String = (0..1_500)
            .map(|_| format!("server{{server_name s.test;{site}}}"))
            .collect();
        let others: String = (0..95).map(|i| format!("listen 10.0.0.{i};")).collect();
        let others = format!("server{{{others}}}").repeat(100);
        let ports: String = (0..8_000)
            .map(|p| format!("listen {};", 10_000 + p))
            .collect();
        let short: String = (0..20_000).map(|n| format!(" n{n:x}")).collect();
        for (what, conf) in [
            (
                "labels",
                format!("server{{listen 80;server_name{names};{site}}}{refuses}"),
            ),
            (
                "wildcards",
                format!(
                    "server{{listen 80;server_name{names};{site}}}{refuses}server{{server_name{above};{site}}}"
                ),
            ),
            ("one name", same + &others),
            (
                "ports",
                format!("server{{{ports}server_name{short};{site}}}"),
            ),
        ] {
            assert!(
                conf.len() < super::super::MAX_TEXT,
                "{what}: {}",
                conf.len()
            );
            let began = super::super::worked();
            let _ = read(&conf);
            let took = super::super::worked() - began;
            eprintln!("{what}: {took:?} for {} bytes", conf.len());
            assert!(took < std::time::Duration::from_secs(1), "{what}: {took:?}");
        }
        // A server that answers for others is read twice, which costs the
        // import nothing.
        let lists: String = (0..4_000)
            .map(|i| format!("deny 10.0.{}.{};", i / 256, i % 256))
            .collect();
        let paths: String = (0..40)
            .map(|i| format!("location /{i} {{ proxy_pass http://a; }}"))
            .collect();
        for listen in ["listen 80;", "listen 80; listen [::]:80;"] {
            let conf = format!(
                "server {{ {listen} server_name d.test; {lists} {paths} deny all; }}
                 server {{ listen 80; server_name s.test; {site} }}"
            );
            let imp = read(&conf).expect(listen);
            assert!(imp.work > super::super::MAX_WORK / 2, "{}", imp.work);
            let named = imp.skipped.iter().filter(|s| s.what == "s.test").count();
            assert_eq!(named, usize::from(listen.contains("::")), "{listen}");
        }
        // Static files under one costly expression, many times.
        let conf = format!(
            "server {{ listen 80; server_name s.test; root /srv; index index.php; \
             location ~ \\.php$ {{ deny all; }} {} }}",
            "location ~ \"[ab].{9}x$\" {} ".repeat(200)
        );
        let _ = read(&conf);
        let took = super::super::worked() - started;
        assert!(took < std::time::Duration::from_secs(8), "{took:?}");
    }
}
