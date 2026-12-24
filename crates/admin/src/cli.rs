//! Management commands over the management API: everything the panel and
//! the terminal manage (configuration, routes, upstreams, domains,
//! certificates, middleware, sites, cache, rollouts, nodes, Doctor,
//! traffic, security, settings); `--help` lists them.
//!
//! They use [`crate::client`], so the API's authorization, validation,
//! guards, optimistic locking and audit apply exactly as in the panel.
//! Output is plain text, or JSON with `--json`. Exit statuses are stable
//! (see [`exit`]) so scripts and GitOps pipelines can rely on them.

use crate::client::{Client, ClientError, Target, json_line, json_shown, sanitize};
use http::Method;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

mod edit;
mod views;

/// Exit statuses of the management commands.
pub mod exit {
    pub const OK: u8 = 0;
    /// Failure: transport, server error, bad local file.
    pub const ERROR: u8 = 1;
    /// Bad command line.
    pub const USAGE: u8 = 2;
    /// The configuration did not validate.
    pub const INVALID: u8 = 3;
    /// Someone else changed the configuration first (stale base version).
    pub const CONFLICT: u8 = 4;
    /// `config diff`: the running configuration differs from the file.
    pub const DRIFT: u8 = 5;
    /// The token is unknown, expired or lacks the permission.
    pub const DENIED: u8 = 6;
    /// `security posture`: something is critical.
    pub const CRITICAL: u8 = 7;
}

pub const USAGE: &str = "\
Management commands (over the management API, with an API token):

  status                                  gateway status and generation
  config validate <file>                  validate a configuration document
  config diff <file>                      running configuration vs file (exit 5 on drift)
  config apply <file> [--dry-run] [--note <text>] [--base <version>]
  config export [--output <file>]         running configuration, deterministic JSON
  config history                          configuration versions
  config show <version> [--output <file>] a stored version's document
  config rollback <version> [--yes]       apply an earlier version again
  config remove-unavailable [--dry-run] [--yes]
                                          remove from the running configuration the parts
                                          this build has no module for; their routes stay
                                          and answer 503 (lists them first; --yes applies
                                          the result as a new version)
  route list                              routes of the running configuration
  route show <route>                      one route as the document holds it
  route put <route> <file>                create or replace a route from a JSON object
  route delete <route> --yes              remove a route
  route retries <route> --attempts <2-5> [--methods <list>] [--statuses <list>]
                [--per-try-timeout <ms>] [--deadline <ms>] [--on-timeout] | --off
                                          retry policy (fields left out are kept)
  route mirror <route> --upstream <id> --percent <1-100> [--methods <list>]
               [--allow-writes] [--body] [--include-query] | --off
                                          copy sampled requests to a second upstream
                                          (credentials are never copied)
  route explain <host> <path> [--method <m>] [--header <name=value>]…
                                          which route each listener gives the request
                                          (asked of the running gateway's routers)
  upstream list                           every target: health and responses by class
  upstream show <upstream>                one upstream as the document holds it
  upstream put <upstream> <file>          create or replace an upstream from a JSON object
  upstream delete <upstream> --yes        remove an upstream no route uses
                                          (route and upstream changes print the
                                          difference first; --dry-run applies nothing)
  topology                                listener → host → route → middlewares →
                                          upstream → targets, with target health
  domain add <name> (--upstream <id> | --target <host:port>) [--canonical www|apex|none]
             [--no-https] [--status 301|302|307|308] [--tenant <t>] [--dry-run]
                                          routes, single-hop www/HTTPS redirects and a
                                          certificate, planned by the server's domain engine
  app setup <route> <wordpress|woocommerce|laravel|node|spa|static>
            [--root <dir>] [--fpm <unix:/path|host:port>] [--fpm-root <dir>]
            [--upstream <id>] [--dry-run]
                                          set a route up for an application (PHP, static,
                                          single-page app, proxy) with its cache and guards
  middleware list                         middleware sets and the routes that carry them
  middleware save <set> <file>            create or replace a set from a JSON file
                                          (an object with description and middlewares)
  middleware apply <set> <route>… [--dry-run]
                                          copy a set's middlewares onto routes
  middleware delete <set> --yes           remove a set (routes keep their middlewares)
  container list                          containers the gateway's Docker provider sees
                                          (listing exposes nothing)
  certificate list                        served certificates: source, state, days left
  certificate import <name> --cert <pem> --key <pem> [--hosts <a,b>] [--default] [--dry-run]
                                          import a PEM pair: the gateway checks and keeps it,
                                          then the certificate entry is applied as a version
                                          (a dry run's pair waits unused and goes after 24 h)
  certificate renew <name>                renew an ACME certificate now
  certificate prune                       remove imported pairs nothing uses (24 h old or more)
  site list                               static sites, their releases and which one is served
  site upload <site> <archive>            upload a .tar.gz, .tar or .zip as a new release
  site serve <site> <release> <route> [--dry-run]
                                          point a static route at a release (a new version)
  site delete <site> [<release>] --yes    remove a release, or a site, that nothing serves
  cache purge --tenant <t> [--host <h>] (--all --yes | --url <u>… | --tag <t>…) [--soft]
  cache stats [--tenant <t>] [--host <h>] what the cache answered: hit, stale, miss, bypass
  rollout set <upstream> <percent> --canary <address>… [--dry-run]
                                          give the canary targets that share of the
                                          upstream's requests (target weights; added if new)
  rollout promote <upstream> --canary <address>… [--dry-run]
                                          only the canary targets stay
  rollout abort <upstream> --canary <address>… [--dry-run]
                                          the canary targets leave
  node list                               further gateway nodes and whether each runs the
                                          running version (exit 5 when one does not)
  node sync                               push the running version to nodes that do not run it
                                          (adding and removing nodes: `node add|remove` on the
                                          panel's host)
  migrate nginx|traefik|caddy <file> [--tenant <t>] [--dry-run]
                                          import another proxy's configuration (Traefik and
                                          Caddy as JSON); lists what was not converted
  security posture                        the panel's own security posture (accounts,
                                          tokens, sign-ins); exit 7 when something is critical
  alert list                              problems the panel found, open ones first; exit 7
                                          when a critical one is open
  security audit [--limit <n>]            the audit log, newest first (default 100, up to 500)
  security users                          the panel's accounts (role, second factor, state)
  security tokens                         API tokens: owner, scopes, expiry, last use
                                          (making and revoking tokens needs a sign-in)
  settings show                           panel version, update state and every module
  diagnostics run [--domain <name>]       Doctor on the running gateway, as the panel runs it
                                          (problems first; exit 7 when something is critical;
                                          `ployrix-gateway-admin doctor` checks this host)
  diagnostics fix <check> <subject> [--yes]
                                          preview the change a finding proposes; --yes applies
                                          exactly that preview as a new version
  traffic routes                          requests per route since the gateway started: total,
                                          by class, p50 and p95 latency
  traffic rates [--interval <s>]          requests and 5xx per second per route, from two
                                          readings <s> seconds apart (default 5)
  traffic requests [--node <name>] [--route <id> | --unmatched] [--host <part>]
                   [--path <part>] [--client <ip or network>] [--method <m>]
                   [--status 404|5xx] [--slow <ms>] [--refused] [--limit <n>]
                                          requests as they are answered, until Ctrl-C or
                                          <n> of them; with the reason of every refusal
                                          (scope `requests`; --json: one object per line)
  container labels <host>… [--port <n>] [--path <prefix>] [--strip-path]
                   [--tls auto|acme|file|off] [--network <name>] [--compress]
                   [--cache none|static|wordpress] [--format labels|compose|docker-run]
                                          the Docker labels that route a container, built by
                                          the server (nothing is applied)

Options:
  --url <url>          management URL [$PLOYRIX_GATEWAY_URL or http://127.0.0.1:9443]
  --token-file <path>  file holding an API token (mode 600) [$PLOYRIX_GATEWAY_TOKEN_FILE]
                       or set $PLOYRIX_GATEWAY_TOKEN; tokens are never taken as arguments
  --ca-file <path>     extra CA certificate(s) for an HTTPS management URL
  --json               machine-readable output

Exit status: 0 ok, 1 error, 2 usage, 3 invalid configuration, 4 conflict
(stale version), 5 drift found by `config diff`, 6 permission denied,
7 a critical finding from `security posture`, `diagnostics run` or
`alert list`.";

/// Commands this module handles (dispatched before the panel's parser).
pub const COMMANDS: &[&str] = &[
    "status",
    "config",
    "migrate",
    "node",
    "route",
    "domain",
    "app",
    "middleware",
    "container",
    "certificate",
    "site",
    "cache",
    "security",
    "rollout",
    "diagnostics",
    "traffic",
    "upstream",
    "topology",
    "settings",
    "alert",
];

#[derive(Debug, Default)]
struct Opts {
    url: Option<String>,
    token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    json: bool,
    dry_run: bool,
    yes: bool,
    all: bool,
    soft: bool,
    note: Option<String>,
    base: Option<i64>,
    output: Option<PathBuf>,
    tenant: Option<String>,
    host: Option<String>,
    urls: Vec<String>,
    tags: Vec<String>,
    canonical: Option<String>,
    no_https: bool,
    status: Option<u16>,
    /// `--status 5xx` (`traffic requests`).
    status_class: Option<String>,
    node: Option<String>,
    route: Option<String>,
    client: Option<String>,
    slow: Option<u32>,
    refused: bool,
    unmatched: bool,
    upstream: Option<String>,
    target: Option<String>,
    root: Option<String>,
    fpm: Option<String>,
    fpm_root: Option<String>,
    method: Option<String>,
    headers: Vec<String>,
    canary: Vec<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    hosts: Vec<String>,
    default_cert: bool,
    domain: Option<String>,
    interval: Option<u64>,
    limit: Option<u32>,
    port: Option<u16>,
    path: Option<String>,
    strip_path: bool,
    tls: Option<String>,
    network: Option<String>,
    compress: bool,
    cache: Option<String>,
    format: Option<String>,
    attempts: Option<u32>,
    methods: Vec<String>,
    statuses: Vec<u16>,
    per_try_timeout: Option<u64>,
    deadline: Option<u64>,
    on_timeout: bool,
    percent: Option<u32>,
    allow_writes: bool,
    body: bool,
    include_query: bool,
    off: bool,
    rest: Vec<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a.as_str() {
            "--url" => o.url = Some(val("--url")?),
            "--token-file" => o.token_file = Some(val("--token-file")?.into()),
            "--ca-file" => o.ca_file = Some(val("--ca-file")?.into()),
            "--json" => o.json = true,
            "--dry-run" => o.dry_run = true,
            "--yes" | "-y" => o.yes = true,
            "--cert" => o.cert = Some(val("--cert")?.into()),
            "--key" => o.key = Some(val("--key")?.into()),
            "--hosts" => o.hosts.extend(
                val("--hosts")?
                    .split(',')
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(str::to_owned),
            ),
            "--default" => o.default_cert = true,
            "--all" => o.all = true,
            "--soft" => o.soft = true,
            "--note" => o.note = Some(val("--note")?),
            "--base" => {
                o.base = Some(
                    val("--base")?
                        .parse()
                        .map_err(|_| "--base: a version number".to_owned())?,
                )
            }
            "--output" | "-o" => o.output = Some(val("--output")?.into()),
            "--tenant" => o.tenant = Some(val("--tenant")?),
            "--host" => o.host = Some(val("--host")?),
            "--url-path" | "--purge-url" => o.urls.push(val(a)?),
            "--tag" => o.tags.push(val("--tag")?),
            "--canonical" => o.canonical = Some(val("--canonical")?),
            "--no-https" => o.no_https = true,
            "--status" => {
                let v = val("--status")?;
                match v.parse() {
                    Ok(n) => o.status = Some(n),
                    Err(_) if v.len() == 3 && v.as_bytes()[1..].eq_ignore_ascii_case(b"xx") => {
                        o.status_class = Some(v);
                    }
                    Err(_) => return Err("--status: a status, such as 301 or 404".to_owned()),
                }
            }
            "--node" => o.node = Some(val("--node")?),
            "--route" => o.route = Some(val("--route")?),
            "--client" => o.client = Some(val("--client")?),
            "--slow" => o.slow = Some(number(&val(a)?, a)?),
            "--refused" => o.refused = true,
            "--unmatched" => o.unmatched = true,
            "--upstream" => o.upstream = Some(val("--upstream")?),
            "--target" => o.target = Some(val("--target")?),
            "--root" => o.root = Some(val("--root")?),
            "--fpm" => o.fpm = Some(val("--fpm")?),
            "--fpm-root" => o.fpm_root = Some(val("--fpm-root")?),
            "--method" => o.method = Some(val("--method")?),
            "--canary" => o.canary.push(val("--canary")?),
            "--domain" => o.domain = Some(val("--domain")?),
            "--interval" => {
                o.interval = Some(
                    val("--interval")?
                        .parse()
                        .ok()
                        .filter(|n| (1..=300).contains(n))
                        .ok_or_else(|| "--interval: seconds, 1 to 300".to_owned())?,
                );
            }
            "--limit" => {
                o.limit = Some(
                    val("--limit")?
                        .parse()
                        .ok()
                        .filter(|n| (1..=500).contains(n))
                        .ok_or_else(|| "--limit: 1 to 500".to_owned())?,
                );
            }
            "--port" => {
                o.port = Some(
                    val("--port")?
                        .parse()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(|| "--port: a port number".to_owned())?,
                );
            }
            "--path" => o.path = Some(val("--path")?),
            "--strip-path" => o.strip_path = true,
            "--tls" => o.tls = Some(val("--tls")?),
            "--network" => o.network = Some(val("--network")?),
            "--compress" => o.compress = true,
            "--cache" => o.cache = Some(val("--cache")?),
            "--format" => o.format = Some(val("--format")?),
            "--attempts" => o.attempts = Some(number(&val(a)?, a)?),
            "--methods" => o.methods.extend(
                val(a)?
                    .split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_ascii_uppercase),
            ),
            "--statuses" => {
                for x in val(a)?.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    o.statuses.push(number(x, a)?);
                }
            }
            "--per-try-timeout" => o.per_try_timeout = Some(number(&val(a)?, a)?),
            "--deadline" => o.deadline = Some(number(&val(a)?, a)?),
            "--on-timeout" => o.on_timeout = true,
            "--percent" => o.percent = Some(number(val(a)?.trim_end_matches('%'), a)?),
            "--allow-writes" => o.allow_writes = true,
            "--body" => o.body = true,
            "--include-query" => o.include_query = true,
            "--off" => o.off = true,
            "--header" => o.headers.push(val("--header")?),
            "--token" => {
                return Err(
                    "tokens are not taken as arguments (they end up in shell history \
                            and process lists); use --token-file or $PLOYRIX_GATEWAY_TOKEN"
                        .into(),
                );
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => o.rest.push(a.clone()),
        }
    }
    Ok(o)
}

/// A whole number for `option` (its range is the server's to check).
fn number<T: std::str::FromStr>(s: &str, option: &str) -> Result<T, String> {
    s.trim()
        .parse()
        .map_err(|_| format!("{option}: a whole number, not {:?}", sanitize(s)))
}

/// Runs a management command; returns the exit status.
pub fn main(args: &[String]) -> u8 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return exit::OK;
    }
    let mut o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return exit::USAGE;
        }
    };
    // `cache purge --url <u>` reads naturally; `--url` is also the
    // management URL, so after `cache purge` it names a page to purge.
    if o.rest.first().map(String::as_str) == Some("cache") {
        o = match reparse_purge_urls(args) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("error: {e}");
                return exit::USAGE;
            }
        };
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return exit::ERROR;
        }
    };
    let json = o.json;
    match rt.block_on(run(o)) {
        Ok(code) => code,
        Err(Failure(code, msg)) => {
            if json {
                println!(
                    "{}",
                    json_line(&json!({"ok": false, "error": msg, "exit": code}))
                );
            } else {
                eprintln!("error: {msg}");
            }
            code
        }
    }
}

/// `--url` before the command is the management URL; after `cache purge`
/// it is a page to purge.
fn reparse_purge_urls(args: &[String]) -> Result<Opts, String> {
    let at = args.iter().position(|a| a == "purge").unwrap_or(args.len());
    let mut fixed: Vec<String> = Vec::with_capacity(args.len());
    for (i, a) in args.iter().enumerate() {
        if i > at && a == "--url" {
            fixed.push("--purge-url".into());
        } else {
            fixed.push(a.clone());
        }
    }
    parse(&fixed)
}

#[derive(Debug)]
struct Failure(u8, String);

impl From<ClientError> for Failure {
    fn from(e: ClientError) -> Self {
        let code = match e.status() {
            Some(401 | 403) => exit::DENIED,
            Some(409 | 412) => exit::CONFLICT,
            Some(400 | 422) => exit::INVALID,
            _ => exit::ERROR,
        };
        Failure(code, e.to_string())
    }
}

fn usage(msg: &str) -> Failure {
    Failure(exit::USAGE, format!("{msg}\n\n{USAGE}"))
}

async fn run(o: Opts) -> Result<u8, Failure> {
    let words: Vec<&str> = o.rest.iter().map(String::as_str).collect();
    // `config validate` of a local file needs no server only when asked
    // to; otherwise the server's validator is the authority.
    let target = Target::resolve(
        o.url.as_deref(),
        o.token_file.as_deref(),
        o.ca_file.clone(),
        &|k| std::env::var(k).ok(),
    )?;
    let c = Client::new(&target)?;
    match words.as_slice() {
        ["status"] => status(&c, &o).await,
        ["config", "validate", file] => validate(&c, &o, Path::new(file)).await,
        ["config", "diff", file] => diff_cmd(&c, &o, Path::new(file)).await,
        ["config", "apply", file] => apply(&c, &o, Path::new(file)).await,
        ["config", "export"] => export(&c, &o).await,
        ["config", "history"] => history(&c, &o).await,
        ["config", "rollback", v] => {
            let v: i64 = v
                .parse()
                .map_err(|_| usage("config rollback: give a version number"))?;
            rollback(&c, &o, v).await
        }
        ["config", "remove-unavailable"] => remove_unavailable(&c, &o).await,
        ["route", "list"] => routes(&c, &o).await,
        ["route", "show", id] => edit::show(&c, edit::Kind::Route, id).await,
        ["route", "put", id, file] => {
            edit::put(&c, &o, edit::Kind::Route, id, Path::new(file)).await
        }
        ["route", "delete", id] => edit::delete(&c, &o, edit::Kind::Route, id).await,
        ["route", "retries", id] => edit::retries(&c, &o, id).await,
        ["route", "mirror", id] => edit::mirror(&c, &o, id).await,
        ["upstream", "list"] => views::upstreams(&c, &o).await,
        ["upstream", "show", id] => edit::show(&c, edit::Kind::Upstream, id).await,
        ["upstream", "put", id, file] => {
            edit::put(&c, &o, edit::Kind::Upstream, id, Path::new(file)).await
        }
        ["upstream", "delete", id] => edit::delete(&c, &o, edit::Kind::Upstream, id).await,
        ["topology"] => views::topology(&c, &o).await,
        ["cache", "stats"] => views::cache_stats(&c, &o).await,
        ["config", "show", v] => {
            let v: i64 = v
                .parse()
                .map_err(|_| usage("config show: give a version number"))?;
            views::config_show(&c, &o, v).await
        }
        ["settings", "show"] => views::settings(&c, &o).await,
        ["security", "users"] => views::users(&c, &o).await,
        ["security", "tokens"] => views::tokens(&c, &o).await,
        ["security", "posture"] => posture(&c, &o).await,
        ["security", "audit"] => audit(&c, &o).await,
        ["alert", "list"] => alerts(&c, &o).await,
        ["diagnostics", "run"] => diagnostics(&c, &o).await,
        ["diagnostics", "fix", check, subject] => diagnostics_fix(&c, &o, check, subject).await,
        ["traffic", "routes"] => traffic_routes(&c, &o).await,
        ["traffic", "rates"] => traffic_rates(&c, &o).await,
        ["traffic", "requests"] => traffic_requests(&c, &o).await,
        ["container", "labels", hosts @ ..] if !hosts.is_empty() => {
            container_labels(&c, &o, hosts).await
        }
        ["node", "list"] => node_list(&c, &o).await,
        ["node", "sync"] => node_sync(&c, &o).await,
        ["rollout", step, upstream] | ["rollout", step, upstream, _] => {
            let percent = match (*step, words.get(3)) {
                ("promote", None) => 100,
                ("abort", None) => 0,
                ("set", Some(p)) => p
                    .trim_end_matches('%')
                    .parse::<u8>()
                    .ok()
                    .filter(|p| *p <= 100)
                    .ok_or_else(|| usage("rollout set: give a percent from 0 to 100"))?,
                _ => {
                    return Err(usage(
                        "rollout set <upstream> <percent> | promote <upstream> | abort <upstream>",
                    ));
                }
            };
            if o.canary.is_empty() {
                return Err(usage(
                    "rollout: name the canary targets with --canary <address>",
                ));
            }
            let req = json!({"upstream": upstream, "canary": o.canary, "percent": percent});
            plan_and_apply(
                &c,
                &o,
                "/api/v1/rollouts/plan",
                &req,
                format!(
                    "rollout {} on {} ({percent}%)",
                    sanitize(step),
                    sanitize(upstream)
                ),
            )
            .await
        }
        ["route", "explain", host, path] => explain(&c, &o, host, path).await,
        ["migrate", source, file] => {
            if !matches!(*source, "nginx" | "traefik" | "caddy") {
                return Err(usage("migrate: the source is nginx, traefik or caddy"));
            }
            let text = read_source(Path::new(file))?;
            let req = json!({"source": source, "text": text, "tenant": o.tenant});
            let plan = c
                .ok(Method::POST, "/api/v1/migrate/plan", Some(&req))
                .await?;
            if !o.json {
                print_report(&plan["report"]);
            }
            apply_plan(&c, &o, plan, format!("import from {}", sanitize(source))).await
        }
        ["domain", "add", name] => {
            let req = domain_request(&o, name)?;
            plan_and_apply(
                &c,
                &o,
                "/api/v1/domains/plan",
                &req,
                format!("domain {}", sanitize(name)),
            )
            .await
        }
        ["app", "setup", route, kind] => {
            let req = app_request(&o, route, kind)?;
            plan_and_apply(
                &c,
                &o,
                "/api/v1/presets/plan",
                &req,
                format!("app {} on {}", sanitize(kind), sanitize(route)),
            )
            .await
        }
        ["middleware", "list"] => middleware_sets(&c, &o).await,
        ["middleware", "save", set, file] => {
            let set = set_name(set)?;
            let body = read_doc(Path::new(file))?;
            let r = c
                .ok(
                    Method::PUT,
                    &format!("/api/v1/middleware-sets/{set}"),
                    Some(&body),
                )
                .await?;
            if o.json {
                println!("{}", json_line(&r));
            } else {
                println!("saved middleware set {set}");
            }
            Ok(exit::OK)
        }
        ["middleware", "apply", set, routes @ ..] if !routes.is_empty() => {
            let set = set_name(set)?;
            for r in routes {
                set_name(r)?;
            }
            plan_and_apply(
                &c,
                &o,
                &format!("/api/v1/middleware-sets/{set}/plan"),
                &json!({"routes": routes}),
                format!("middleware set {set} on {}", routes.join(", ")),
            )
            .await
        }
        ["middleware", "delete", set] => {
            let set = set_name(set)?;
            if !o.yes {
                return Err(usage("middleware delete: confirm with --yes"));
            }
            c.ok(
                Method::DELETE,
                &format!("/api/v1/middleware-sets/{set}"),
                None,
            )
            .await?;
            if !o.json {
                println!("deleted middleware set {set}; routes keep their middlewares");
            }
            Ok(exit::OK)
        }
        ["container", "list"] => containers(&c, &o).await,
        ["certificate", "list"] => certificates(&c, &o).await,
        ["certificate", "renew", name] => renew(&c, &o, name).await,
        ["certificate", "import", name] => certificate_import(&c, &o, name).await,
        ["site", "list"] => site_list(&c, &o).await,
        ["site", "upload", site, archive] => site_upload(&c, &o, site, Path::new(archive)).await,
        ["site", "serve", site, release, route] => site_serve(&c, &o, site, release, route).await,
        ["site", "delete", site] => site_delete(&c, &o, site, None).await,
        ["site", "delete", site, release] => site_delete(&c, &o, site, Some(release)).await,
        ["certificate", "prune"] => {
            let v = c
                .ok(Method::POST, "/api/v1/certificates/prune", Some(&json!({})))
                .await?;
            if o.json {
                println!("{}", json_line(&v));
            } else {
                println!(
                    "removed {} unused imported pair(s) and {} interrupted import(s); kept {}",
                    v["removed"], v["staging"], v["kept"]
                );
            }
            Ok(exit::OK)
        }
        ["cache", "purge"] => purge(&c, &o).await,
        _ => Err(usage("unknown management command")),
    }
}

fn read_doc(file: &Path) -> Result<Value, Failure> {
    const MAX: u64 = 16 * 1024 * 1024;
    let meta = std::fs::metadata(file)
        .map_err(|e| Failure(exit::ERROR, format!("{}: {e}", file.display())))?;
    if !meta.is_file() || meta.len() > MAX {
        return Err(Failure(
            exit::ERROR,
            format!("{}: not a regular file of at most 16 MiB", file.display()),
        ));
    }
    let text = std::fs::read(file)
        .map_err(|e| Failure(exit::ERROR, format!("{}: {e}", file.display())))?;
    serde_json::from_slice(&text).map_err(|e| {
        Failure(
            exit::INVALID,
            format!("{}: not valid JSON: {e}", file.display()),
        )
    })
}

/// The running document and its version.
async fn current(c: &Client) -> Result<(Option<i64>, Value), Failure> {
    let r = c.ok(Method::GET, "/api/v1/config", None).await?;
    Ok((r["version"].as_i64(), r["document"].clone()))
}

async fn server_validate(c: &Client, doc: &Value) -> Result<Option<String>, Failure> {
    let r = c
        .ok(Method::POST, "/api/v1/config/validate", Some(doc))
        .await?;
    if r["valid"].as_bool() == Some(true) {
        return Ok(None);
    }
    Ok(Some(validation_text(&r)))
}

/// A refusal as one line per broken rule (`path: message`), or the
/// server's single message when it gives no list.
fn validation_text(r: &Value) -> String {
    let lines: Vec<String> = r["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let m = e["message"].as_str()?;
            Some(match e["path"].as_str().filter(|p| !p.is_empty()) {
                Some(p) => format!("  {}: {}", sanitize(p), sanitize(m)),
                None => format!("  {}", sanitize(m)),
            })
        })
        .collect();
    if lines.is_empty() {
        sanitize(
            r["error"]
                .as_str()
                .unwrap_or("the configuration is not valid"),
        )
    } else {
        let hint = r["hint"]
            .as_str()
            .map(|h| format!("\n{}", sanitize(h)))
            .unwrap_or_default();
        format!(
            "the configuration is not valid:\n{}{hint}",
            lines.join("\n")
        )
    }
}

async fn status(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let s = c.ok(Method::GET, "/api/v1/gateway/status", None).await?;
    if o.json {
        println!("{}", json_line(&s));
        return Ok(exit::OK);
    }
    let mut out = String::new();
    for k in [
        "version",
        "generation",
        "uptime_seconds",
        "routes",
        "certificates",
    ] {
        if let Some(v) = s.get(k).filter(|v| !v.is_null()) {
            let _ = writeln!(out, "{k:<16} {}", plain(v));
        }
    }
    if let Some(e) = s.get("config_error").and_then(Value::as_str) {
        let _ = writeln!(out, "config_error     {}", sanitize(e));
    }
    print!("{out}");
    Ok(exit::OK)
}

async fn validate(c: &Client, o: &Opts, file: &Path) -> Result<u8, Failure> {
    let doc = read_doc(file)?;
    let err = server_validate(c, &doc).await?;
    if o.json {
        println!(
            "{}",
            json_line(&json!({"valid": err.is_none(), "error": err}))
        );
    } else if let Some(e) = &err {
        eprintln!("{}: invalid: {e}", file.display());
    } else {
        println!("{}: valid", file.display());
    }
    Ok(if err.is_some() {
        exit::INVALID
    } else {
        exit::OK
    })
}

async fn diff_cmd(c: &Client, o: &Opts, file: &Path) -> Result<u8, Failure> {
    let want = read_doc(file)?;
    let (version, have) = current(c).await?;
    let changes = diff(&have, &want);
    print_changes(o, version, &changes);
    Ok(if changes.is_empty() {
        exit::OK
    } else {
        exit::DRIFT
    })
}

/// The `POST /domains/plan` request of `domain add`.
fn domain_request(o: &Opts, name: &str) -> Result<Value, Failure> {
    let canonical = o.canonical.as_deref().unwrap_or("www");
    if !matches!(canonical, "www" | "apex" | "none") {
        return Err(usage("--canonical: www, apex or none"));
    }
    if o.status_class.is_some() {
        return Err(usage("--status: 301, 302, 307 or 308"));
    }
    let mut r = json!({"domain": name, "canonical": canonical, "https": !o.no_https,
                       "redirect_status": o.status.unwrap_or(308)});
    if let Some(t) = &o.tenant {
        r["tenant"] = json!(t);
    }
    match (&o.upstream, &o.target) {
        (Some(u), None) => r["upstream"] = json!(u),
        (None, Some(t)) => r["target"] = json!(t),
        _ => {
            return Err(usage(
                "domain add: give --upstream <id> or --target <host:port>",
            ));
        }
    }
    Ok(r)
}

/// The `POST /presets/plan` request of `app setup`.
fn app_request(o: &Opts, route: &str, kind: &str) -> Result<Value, Failure> {
    if !matches!(
        kind,
        "wordpress" | "woocommerce" | "laravel" | "node" | "spa" | "static"
    ) {
        return Err(usage(
            "app setup: the kind is wordpress, woocommerce, laravel, node, spa or static",
        ));
    }
    let mut r = json!({"route": route, "app": kind});
    for (k, v) in [
        ("root", &o.root),
        ("fpm", &o.fpm),
        ("fpm_root", &o.fpm_root),
        ("upstream", &o.upstream),
    ] {
        if let Some(v) = v {
            r[k] = json!(v);
        }
    }
    Ok(r)
}

/// `domain add` and `app setup`: the server plans (validates, diffs);
/// applied with the planned version as base unless `--dry-run`.
/// Another proxy's configuration file, as text.
fn read_source(file: &Path) -> Result<String, Failure> {
    let max = crate::migrate::MAX_TEXT as u64;
    let meta = std::fs::metadata(file)
        .map_err(|e| Failure(exit::ERROR, format!("{}: {e}", file.display())))?;
    if !meta.is_file() || meta.len() > max {
        return Err(Failure(
            exit::ERROR,
            format!(
                "{}: not a regular file of at most {} KiB",
                file.display(),
                max / 1024
            ),
        ));
    }
    std::fs::read_to_string(file)
        .map_err(|e| Failure(exit::ERROR, format!("{}: {e}", file.display())))
}

/// What an import did not convert, needing a decision first.
fn print_report(r: &Value) {
    let list = r["not_converted"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let (review, defaults): (Vec<&Value>, Vec<&Value>) =
        list.iter().partition(|s| s["harmless"] != true);
    println!(
        "{} route(s) and {} upstream(s) converted; {} item(s) to review, {} covered by the gateway's defaults",
        plain(&r["routes"]),
        plain(&r["upstreams"]),
        review.len(),
        defaults.len()
    );
    for s in review {
        println!(
            "  not converted: {} — {} ({})",
            sanitize(s["what"].as_str().unwrap_or_default()),
            sanitize(s["reason"].as_str().unwrap_or_default()),
            sanitize(s["at"].as_str().unwrap_or_default())
        );
    }
}

async fn plan_and_apply(
    c: &Client,
    o: &Opts,
    path: &str,
    req: &Value,
    default_note: String,
) -> Result<u8, Failure> {
    let plan = c.ok(Method::POST, path, Some(req)).await?;
    apply_plan(c, o, plan, default_note).await
}

/// Prints a plan's notes and applies it with its version (unless a dry
/// run).
async fn apply_plan(
    c: &Client,
    o: &Opts,
    plan: Value,
    default_note: String,
) -> Result<u8, Failure> {
    if plan["valid"].as_bool() != Some(true) {
        return Err(Failure(
            exit::INVALID,
            format!(
                "the planned configuration is not valid: {}",
                sanitize(plan["error"].as_str().unwrap_or("unknown error"))
            ),
        ));
    }
    let notes: Vec<String> = plan["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize)
        .collect();
    let base = plan["version"].as_i64();
    if !o.json {
        for n in &notes {
            println!("{n}");
        }
    }
    let changes = plan["changes"].as_array().map_or(0, Vec::len);
    if o.dry_run {
        dry_apply(c, &plan["document"], base).await?;
        if o.json {
            println!(
                "{}",
                json!({"ok": true, "dry_run": true, "version": base, "notes": notes,
                       "changes": plan["changes"]})
            );
        } else {
            println!("dry run: {changes} change(s), nothing applied");
        }
        return Ok(exit::OK);
    }
    let note = o.note.clone().unwrap_or(default_note);
    let r = c
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": plan["document"], "base": base, "note": note})),
        )
        .await?;
    let unchanged = r["unchanged"] == true;
    if o.json {
        println!(
            "{}",
            json!({"ok": true, "version": r["version"], "notes": notes,
                   "changes": if unchanged { 0 } else { changes }, "unchanged": unchanged})
        );
    } else if unchanged {
        println!(
            "nothing to change: version {} already holds this",
            plain(&r["version"])
        );
    } else {
        println!(
            "applied {changes} change(s) as version {}",
            plain(&r["version"])
        );
    }
    Ok(exit::OK)
}

/// The apply's own checks for `doc` (authorization, validation, `base`
/// still current) without recording or applying it: a dry run that passes
/// is one the real run passes too.
async fn dry_apply(c: &Client, doc: &Value, base: Option<i64>) -> Result<(), Failure> {
    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": doc, "base": base, "dry_run": true})),
    )
    .await?;
    Ok(())
}

async fn apply(c: &Client, o: &Opts, file: &Path) -> Result<u8, Failure> {
    let want = read_doc(file)?;
    if let Some(e) = server_validate(c, &want).await? {
        return Err(Failure(
            exit::INVALID,
            format!("{}: invalid: {e}", file.display()),
        ));
    }
    let (running, have) = current(c).await?;
    let base = o.base.or(running);
    if o.base.is_some() && o.base != running {
        return Err(Failure(
            exit::CONFLICT,
            format!(
                "the running configuration is version {}, not {}; diff again before applying",
                running.map_or("none".into(), |v| v.to_string()),
                o.base.unwrap_or_default()
            ),
        ));
    }
    let changes = diff(&have, &want);
    if o.dry_run && !changes.is_empty() {
        dry_apply(c, &want, base).await?;
    }
    if o.dry_run || changes.is_empty() {
        print_changes(o, running, &changes);
        if !o.json {
            println!(
                "{}",
                if changes.is_empty() {
                    "nothing to apply"
                } else {
                    "dry run: nothing applied"
                }
            );
        }
        return Ok(exit::OK);
    }
    let note = o
        .note
        .clone()
        .unwrap_or_else(|| format!("applied from {}", file.display()));
    let r = c
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": want, "base": base, "note": note})),
        )
        .await?;
    if o.json {
        println!(
            "{}",
            json!({"ok": true, "version": r["version"], "changes": changes.len()})
        );
    } else {
        println!(
            "applied {} change(s) as version {}",
            changes.len(),
            plain(&r["version"])
        );
    }
    Ok(exit::OK)
}

async fn export(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let (_, doc) = current(c).await?;
    if doc.is_null() {
        return Err(Failure(
            exit::ERROR,
            "no configuration is running yet".into(),
        ));
    }
    // serde_json's map is ordered by key here, so this is deterministic.
    let mut text =
        serde_json::to_string_pretty(&doc).map_err(|e| Failure(exit::ERROR, e.to_string()))?;
    text.push('\n');
    match &o.output {
        Some(p) => write_new(p, text.as_bytes())?,
        None => print!("{}", json_shown(&text)),
    }
    Ok(exit::OK)
}

/// Writes `bytes` to `p` through a temporary file in the same directory and
/// a rename, so a reader never sees half a file; mode 600 because exports
/// can hold password hashes.
fn write_new(p: &Path, bytes: &[u8]) -> Result<(), Failure> {
    use std::io::Write;
    let dir = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = p
        .file_name()
        .ok_or_else(|| Failure(exit::USAGE, format!("{}: not a file name", p.display())))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let err = |e: std::io::Error| Failure(exit::ERROR, format!("{}: {e}", p.display()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(err)?;
    let res = f
        .write_all(bytes)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, p));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(err)
}

async fn history(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let r = c.ok(Method::GET, "/api/v1/config/versions", None).await?;
    if o.json {
        println!("{}", json_line(&r));
        return Ok(exit::OK);
    }
    let current = r["current"].as_i64();
    println!(
        "{:<4} {:<8} {:<12} {:<22} {:<20} NOTE",
        "", "VERSION", "STATE", "CREATED (UTC)", "AUTHOR"
    );
    for v in r["versions"].as_array().into_iter().flatten() {
        let id = v["id"].as_i64();
        println!(
            "{:<4} {:<8} {:<12} {:<22} {:<20} {}",
            if id == current { "*" } else { "" },
            plain(&v["id"]),
            version_state(v),
            {
                let t = v.get("created_at").or_else(|| v.get("created"));
                t.and_then(Value::as_i64)
                    .map_or_else(|| plain(t.unwrap_or(&Value::Null)), utc)
            },
            sanitize(v["author"].as_str().unwrap_or("")),
            {
                // Why a refused version was refused goes with its note.
                let note = sanitize(v["note"].as_str().unwrap_or(""));
                match v["error"].as_str().filter(|e| !e.is_empty()) {
                    Some(e) if note.is_empty() => sanitize(e),
                    Some(e) => format!("{note} ({})", sanitize(e)),
                    None => note,
                }
            },
        );
    }
    Ok(exit::OK)
}

/// How a stored version ended: every apply is recorded before the gateway
/// is asked, so one it refused is in the history too and never ran.
fn version_state(v: &Value) -> &'static str {
    match (v["applied"].as_bool(), v["error"].as_str()) {
        (Some(true), _) => "applied",
        (_, Some(e)) if !e.is_empty() => "refused",
        _ => "not applied",
    }
}

/// `config remove-unavailable`: what the running configuration holds that
/// this build has no module for, and with `--yes` the configuration
/// without it as a new version.
async fn remove_unavailable(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let ask = |dry_run: bool| json!({"base": o.base, "dry_run": dry_run});
    let listed = c
        .ok(
            Method::POST,
            "/api/v1/config/remove-unavailable",
            Some(&ask(true)),
        )
        .await?;
    let parts: Vec<Value> = listed["removed"].as_array().cloned().unwrap_or_default();
    let apply = o.yes && !o.dry_run && !parts.is_empty();
    if !o.json {
        if parts.is_empty() {
            println!(
                "nothing to remove: this build has every module the running configuration uses"
            );
            return Ok(exit::OK);
        }
        println!(
            "version {} holds {} part(s) this build has no module for:",
            plain(&listed["version"]),
            parts.len()
        );
        for p in &parts {
            println!(
                "  {}  ({})",
                sanitize(p["path"].as_str().unwrap_or("")),
                sanitize(p["what"].as_str().unwrap_or(""))
            );
        }
        for id in listed["routes_answering_503"]
            .as_array()
            .into_iter()
            .flatten()
        {
            println!(
                "route '{}' will answer 503; delete it yourself if you want its requests to go to another route",
                sanitize(id.as_str().unwrap_or(""))
            );
        }
    }
    if !apply {
        if o.json {
            println!(
                "{}",
                json!({"ok": true, "applied": false, "version": listed["version"], "removed": parts, "routes_answering_503": listed["routes_answering_503"]})
            );
        } else if o.dry_run {
            println!("dry run: nothing removed");
        } else {
            println!(
                "add --yes to remove them (the stored version stays in the history; `config rollback` to it on a build that has the module brings them back)"
            );
        }
        return Ok(exit::OK);
    }
    // On the version that was listed: a change in between is a conflict.
    let r = c
        .ok(
            Method::POST,
            "/api/v1/config/remove-unavailable",
            Some(&json!({"base": listed["version"], "dry_run": false})),
        )
        .await?;
    if o.json {
        println!(
            "{}",
            json!({"ok": true, "applied": true, "version": r["version"], "removed": r["removed"], "routes_answering_503": r["routes_answering_503"]})
        );
    } else {
        println!(
            "removed {} part(s); the rest is applied as version {}",
            r["removed"].as_array().map_or(0, Vec::len),
            plain(&r["version"])
        );
        for id in r["routes_answering_503"].as_array().into_iter().flatten() {
            println!(
                "route '{}' answers 503; delete it yourself if you want its requests to go to another route",
                sanitize(id.as_str().unwrap_or(""))
            );
        }
    }
    Ok(exit::OK)
}

async fn rollback(c: &Client, o: &Opts, version: i64) -> Result<u8, Failure> {
    let (running, have) = current(c).await?;
    let target = c
        .ok(
            Method::GET,
            &format!("/api/v1/config/versions/{version}"),
            None,
        )
        .await?;
    let want = target
        .get("document")
        .cloned()
        .map(|d| match d {
            Value::String(s) => serde_json::from_str(&s).unwrap_or(Value::Null),
            other => other,
        })
        .unwrap_or(Value::Null);
    let changes = diff(&have, &want);
    if o.dry_run || !o.yes {
        print_changes(o, running, &changes);
        if !o.dry_run && !o.json {
            println!("add --yes to roll back to version {version}");
        }
        return Ok(exit::OK);
    }
    let r = c
        .ok(
            Method::POST,
            &format!("/api/v1/config/versions/{version}/rollback"),
            Some(&json!({"base": running})),
        )
        .await?;
    if o.json {
        println!(
            "{}",
            json_line(&json!({"ok": true, "version": r["version"]}))
        );
    } else {
        println!(
            "rolled back to version {version} as new version {}",
            plain(&r["version"])
        );
    }
    Ok(exit::OK)
}

async fn routes(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let (_, doc) = current(c).await?;
    let list: Vec<Value> = doc["routes"].as_array().cloned().unwrap_or_default();
    if o.json {
        println!("{}", json_line(&Value::Array(list)));
        return Ok(exit::OK);
    }
    println!("{:<24} {:<36} {:<16} ACTION", "ID", "HOSTS", "PATH");
    for r in &list {
        let hosts = r["hosts"]
            .as_array()
            .map(|h| {
                h.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let path = r["path_prefix"]
            .as_str()
            .or_else(|| r["path"].as_str())
            .unwrap_or("/");
        // `action` is tagged by `type` (proxy, redirect, static, php, …).
        let kind = r["action"]["type"].as_str().unwrap_or("");
        let action = match r["action"]["upstream"].as_str() {
            Some(u) => format!("{kind} → {u}"),
            None => kind.to_owned(),
        };
        println!(
            "{:<24} {:<36} {:<16} {}",
            sanitize(r["id"].as_str().unwrap_or("")),
            sanitize(&hosts),
            sanitize(path),
            sanitize(&action)
        );
    }
    Ok(exit::OK)
}

async fn certificates(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let inv = c.ok(Method::GET, "/api/v1/certificates", None).await?;
    if o.json {
        println!("{}", json_line(&inv));
        return Ok(exit::OK);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!(
        "{:<24} {:<6} {:<15} {:>9}  HOSTS",
        "NAME", "SOURCE", "STATE", "DAYS LEFT"
    );
    for c in inv.as_array().into_iter().flatten() {
        let hosts = c["hosts"]
            .as_array()
            .map(|h| {
                h.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let end = c["certificate"]["not_after_unix"].as_u64();
        let state = if c["problem"].is_string() || c["acme_state"] == "failing" {
            "problem"
        } else {
            match end {
                Some(t) if t <= now => "expired",
                // Issued by another ACME directory: served until the new
                // one is issued.
                Some(_) if c["acme_state"] == "reorder_pending" => "reorder pending",
                Some(t) if t - now < 14 * 86_400 => "expiring",
                Some(_) => "ok",
                None => c["acme_state"].as_str().unwrap_or("unknown"),
            }
        };
        println!(
            "{:<24} {:<6} {:<15} {:>9}  {}",
            sanitize(c["name"].as_str().unwrap_or("")),
            sanitize(c["source"].as_str().unwrap_or("")),
            sanitize(state),
            end.map_or(String::new(), |t| ((i128::from(t) - i128::from(now))
                / 86_400)
                .to_string()),
            sanitize(&hosts)
        );
        if let Some(e) = c["problem"].as_str().or_else(|| c["last_error"].as_str()) {
            println!("    {}", sanitize(e));
        }
        if let Some(d) = c["acme_directory"].as_str() {
            println!("    issued by {}", sanitize(d));
        }
    }
    Ok(exit::OK)
}

/// `container list`: Docker discovery through the API (the admin never
/// reaches Docker itself).
async fn node_list(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/nodes", None).await?;
    let nodes = v["nodes"].as_array().map(Vec::as_slice).unwrap_or_default();
    if o.json {
        println!("{}", json_line(&v));
    } else if nodes.is_empty() {
        println!("no further nodes (add one on the panel's host: node add)");
    } else {
        for n in nodes {
            let state = if n["in_sync"] == true {
                "in sync".to_owned()
            } else if n["reachable"] == true {
                format!(
                    "drift: runs {}",
                    sanitize(n["revision"].as_str().unwrap_or("nothing"))
                )
            } else {
                format!(
                    "unreachable: {}",
                    sanitize(n["error"].as_str().unwrap_or(""))
                )
            };
            let limits = if n["limits"]["shared"] == false {
                format!(
                    "; limits counted on its own: {}",
                    sanitize(n["limits"]["problem"].as_str().unwrap_or(""))
                )
            } else {
                String::new()
            };
            println!(
                "{:<20} {:<28} {}{}{limits}",
                sanitize(n["name"].as_str().unwrap_or("")),
                sanitize(n["address"].as_str().unwrap_or("")),
                state,
                node_content(n)
            );
        }
    }
    Ok(if nodes.iter().all(|n| n["in_sync"] == true) {
        exit::OK
    } else {
        exit::DRIFT
    })
}

/// `sha256:0123456789ab` (the first 12 hex digits), or `-`.
fn short_digest(d: Option<&str>) -> String {
    match d.and_then(|d| d.strip_prefix("sha256:")) {
        Some(h) if h.len() >= 12 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            format!("sha256:{}", &h[..12])
        }
        _ => "-".into(),
    }
}

/// A node's static content against the running version, or empty.
fn node_content(n: &Value) -> String {
    let c = &n["content"];
    if c.is_null() || c["shared"] == true {
        return String::new();
    }
    if let Some(p) = c["problem"].as_str() {
        return format!("; content: {}", sanitize(p));
    }
    let missing: Vec<String> = c["missing"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize)
        .collect();
    if missing.is_empty() {
        format!("; content: {} release(s) in sync", plain(&c["present"]))
    } else {
        format!(
            "; content: missing {} of {} ({})",
            missing.len(),
            plain(&c["needed"]),
            missing.join(", ")
        )
    }
}

async fn node_sync(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c
        .ok(Method::POST, "/api/v1/nodes/sync", Some(&json!({})))
        .await?;
    let steps = v["steps"].as_array().map(Vec::as_slice).unwrap_or_default();
    if o.json {
        println!("{}", json_line(&v));
    } else {
        for s in steps {
            println!(
                "{:<20} {}{}",
                sanitize(s["name"].as_str().unwrap_or("")),
                sanitize(s["outcome"].as_str().unwrap_or("")),
                s["error"]
                    .as_str()
                    .map(|e| format!(": {}", sanitize(e)))
                    .unwrap_or_default()
            );
        }
    }
    Ok(if steps.iter().any(|s| s["outcome"] == "failed") {
        exit::ERROR
    } else {
        exit::OK
    })
}

async fn posture(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/security/posture", None).await?;
    if o.json {
        println!("{}", json_line(&v));
    } else {
        for ch in v["checks"].as_array().into_iter().flatten() {
            println!(
                "{:<15} {:<8} {}: {}",
                sanitize(ch["level"].as_str().unwrap_or("")),
                sanitize(ch["id"].as_str().unwrap_or("")),
                sanitize(ch["title"].as_str().unwrap_or("")),
                sanitize(ch["detail"].as_str().unwrap_or(""))
            );
            if let Some(f) = ch["fix"].as_str() {
                println!("{:<24} fix: {}", "", sanitize(f));
            }
        }
    }
    let critical = v["checks"]
        .as_array()
        .is_some_and(|a| a.iter().any(|c| c["level"] == "critical"));
    Ok(if critical { exit::CRITICAL } else { exit::OK })
}

/// The `POST /inspect` question of `route explain`.
fn explain_request(o: &Opts, host: &str, path: &str) -> Result<Value, Failure> {
    let mut headers = serde_json::Map::new();
    for h in &o.headers {
        let Some((k, v)) = h.split_once('=') else {
            return Err(usage("--header: name=value"));
        };
        headers.insert(k.trim().to_owned(), json!(v));
    }
    Ok(json!({"host": host, "path": path,
              "method": o.method.as_deref().unwrap_or("GET"), "headers": headers}))
}

async fn explain(c: &Client, o: &Opts, host: &str, path: &str) -> Result<u8, Failure> {
    let req = explain_request(o, host, path)?;
    let v = c.ok(Method::POST, "/api/v1/inspect", Some(&req)).await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    println!(
        "{} {}{} (generation {})",
        sanitize(v["method"].as_str().unwrap_or("")),
        sanitize(v["host"].as_str().unwrap_or("")),
        sanitize(v["path"].as_str().unwrap_or("")),
        plain(&v["generation"])
    );
    for l in v["listeners"].as_array().into_iter().flatten() {
        let name = sanitize(l["listener"].as_str().unwrap_or(""));
        if l["protocol"] == "tcp" {
            println!("  {name}: TCP listener (routes by TLS server name)");
            continue;
        }
        if l["acme_challenge"] == true {
            println!("  {name}: answered by the ACME HTTP-01 responder before routing");
        }
        match l["chosen"].as_object() {
            Some(r) => println!(
                "  {name}: route {} -> {} {}{}",
                sanitize(r["id"].as_str().unwrap_or("")),
                sanitize(r["action"].as_str().unwrap_or("")),
                plain(&r["target"]),
                match r["middlewares"].as_array() {
                    Some(m) if !m.is_empty() => format!(
                        " · {}",
                        m.iter()
                            .map(|x| sanitize(x.as_str().unwrap_or("")))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    _ => String::new(),
                }
            ),
            None if l["route"].is_string() => {
                println!(
                    "  {name}: route {}",
                    sanitize(l["route"].as_str().unwrap_or(""))
                );
            }
            None => println!("  {name}: no route (404)"),
        }
        for r in l["candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["chosen"] != true)
        {
            println!(
                "      not {}: prefix {}{}{}{}{}, priority {}",
                sanitize(r["id"].as_str().unwrap_or("")),
                sanitize(r["path_prefix"].as_str().unwrap_or("/")),
                match r["path_regex"].as_str() {
                    Some(x) => format!(" matching {}", sanitize(x)),
                    None if r["path_exact"] == true => " (exact)".to_owned(),
                    None => String::new(),
                },
                match r["methods"].as_array() {
                    Some(m) if !m.is_empty() => format!(
                        ", methods {}",
                        m.iter().map(plain).collect::<Vec<_>>().join("/")
                    ),
                    _ => String::new(),
                },
                match r["header_names"].as_array() {
                    Some(h) if !h.is_empty() => format!(
                        ", headers {}",
                        h.iter().map(plain).collect::<Vec<_>>().join(",")
                    ),
                    _ => String::new(),
                },
                match r["query_names"].as_array() {
                    Some(q) if !q.is_empty() => format!(
                        ", query {}",
                        q.iter().map(plain).collect::<Vec<_>>().join(",")
                    ),
                    _ => String::new(),
                },
                plain(&r["priority"])
            );
        }
    }
    Ok(exit::OK)
}

/// A set or route name as the gateway's identifier syntax allows (also
/// keeps the name safe in a URL path).
fn set_name(s: &str) -> Result<&str, Failure> {
    if ployrix_gateway_config::is_valid_id(s) {
        Ok(s)
    } else {
        Err(usage(
            "names are lower-case letters, digits, '.', '_' and '-' (at most 128)",
        ))
    }
}

async fn middleware_sets(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let d = c.ok(Method::GET, "/api/v1/middleware-sets", None).await?;
    if o.json {
        println!("{}", json_line(&d));
        return Ok(exit::OK);
    }
    println!("{:<24} {:<48} USED BY", "SET", "MIDDLEWARES");
    for s in d["sets"].as_array().into_iter().flatten() {
        let fields = s["middlewares"]
            .as_object()
            .map(|m| m.keys().map(|k| sanitize(k)).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        let used = match s["used_by"].as_array() {
            Some(a) if a.is_empty() => "-".to_owned(),
            Some(a) => a
                .iter()
                .map(|r| sanitize(r.as_str().unwrap_or("")))
                .collect::<Vec<_>>()
                .join(","),
            None => "(gateway unreachable)".to_owned(),
        };
        println!(
            "{:<24} {:<48} {}",
            sanitize(s["name"].as_str().unwrap_or("")),
            fields,
            used
        );
    }
    Ok(exit::OK)
}

async fn containers(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let d = c.ok(Method::GET, "/api/v1/containers", None).await?;
    if o.json {
        println!("{}", json_line(&d));
        return Ok(exit::OK);
    }
    if d["enabled"] != true {
        println!("Docker discovery is off: the gateway runs without --docker");
        return Ok(exit::OK);
    }
    if d["connected"] == false {
        println!(
            "the gateway cannot reach Docker: {}",
            sanitize(d["last_error"].as_str().unwrap_or("unknown error"))
        );
    }
    println!(
        "{:<32} {:<24} {:<12} ROUTING  ADDRESSES",
        "CONTAINER", "COMPOSE", "PORTS"
    );
    for x in d["containers"].as_array().into_iter().flatten() {
        let compose = match (x["compose_project"].as_str(), x["compose_service"].as_str()) {
            (Some(p), Some(s)) => format!("{p}/{s}"),
            _ => "-".into(),
        };
        let ports = x["ports"]
            .as_array()
            .map(|p| p.iter().map(plain).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        let addrs = x["networks"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(n, ip)| format!("{n}={}", ip.as_str().unwrap_or("-")))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let routing = match (x["opted_in"].as_bool(), x["state"].as_str()) {
            (Some(true), Some(s)) => s,
            (Some(true), None) => "opted-in",
            _ => "-",
        };
        println!(
            "{:<32} {:<24} {:<12} {:<8} {}",
            sanitize(x["name"].as_str().unwrap_or("")),
            sanitize(&compose),
            sanitize(&ports),
            sanitize(routing),
            sanitize(&addrs)
        );
    }
    Ok(exit::OK)
}

/// `certificate renew`: asks the gateway to issue an ACME certificate now.
async fn renew(c: &Client, o: &Opts, name: &str) -> Result<u8, Failure> {
    c.ok(
        Method::POST,
        &format!("/api/v1/certificates/{name}/renew"),
        None,
    )
    .await?;
    if o.json {
        println!("{}", json_line(&json!({"ok": true, "queued": name})));
    } else {
        println!(
            "renewal of {} queued; `certificate list` shows the result",
            sanitize(name)
        );
    }
    Ok(exit::OK)
}

/// A file of at most `max` bytes, read whole (certificates, keys,
/// archives): never a link, a folder or a device.
fn read_small(file: &Path, max: u64, what: &str) -> Result<Vec<u8>, Failure> {
    let fail = |m: String| Failure(exit::ERROR, format!("{what} {}: {m}", file.display()));
    let meta = std::fs::symlink_metadata(file).map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() {
        return Err(fail("not a regular file".into()));
    }
    if meta.len() > max {
        return Err(fail(format!("larger than {max} bytes")));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::fs::File::open(file)
        .and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, max + 1), &mut buf))
        .map_err(|e| fail(e.to_string()))?;
    if buf.len() as u64 > max {
        return Err(fail(format!("larger than {max} bytes")));
    }
    Ok(buf)
}

/// The body of `certificate import`. The key is read into memory that is
/// wiped when dropped; it is never printed.
fn import_request(o: &Opts, name: &str) -> Result<Value, Failure> {
    const MAX_PEM: u64 = 64 * 1024;
    let (Some(cert), Some(key)) = (&o.cert, &o.key) else {
        return Err(usage("certificate import: --cert and --key are required"));
    };
    let text = |b: Vec<u8>, what: &str| {
        String::from_utf8(b).map_err(|_| Failure(exit::INVALID, format!("{what}: not PEM text")))
    };
    let cert_pem = text(read_small(cert, MAX_PEM, "certificate")?, "certificate")?;
    let key_pem = zeroize::Zeroizing::new(text(read_small(key, MAX_PEM, "key")?, "key")?);
    let mut req = json!({"name": name, "cert_pem": cert_pem, "key_pem": key_pem.as_str()});
    if !o.hosts.is_empty() {
        req["hosts"] = json!(o.hosts);
    }
    if o.default_cert {
        req["default"] = json!(true);
    }
    Ok(req)
}

/// `certificate import`: the gateway checks the pair and keeps it; the
/// plan (the certificate entry) is then applied with its version.
async fn certificate_import(c: &Client, o: &Opts, name: &str) -> Result<u8, Failure> {
    let req = zeroize::Zeroizing::new(import_request(o, name)?.to_string());
    let a = c
        .call(
            Method::POST,
            "/api/v1/certificates/import",
            Some(req.as_bytes().to_vec()),
        )
        .await?;
    drop(req);
    let plan = a.json().unwrap_or(Value::Null);
    if !a.status.is_success() {
        let msg = plan["error"].as_str().unwrap_or("the import was refused");
        let code = match a.status.as_u16() {
            401 | 403 => exit::DENIED,
            409 => exit::CONFLICT,
            400 | 422 => exit::INVALID,
            _ => exit::ERROR,
        };
        return Err(Failure(
            code,
            format!("certificate import: {}", sanitize(msg)),
        ));
    }
    if !o.json {
        let cert = &plan["certificate"];
        println!(
            "checked: {} (issuer {})",
            sanitize(
                &cert["names"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            sanitize(cert["issuer"].as_str().unwrap_or("unknown"))
        );
        if o.dry_run {
            println!("the pair waits unused on the gateway and is removed after 24 hours");
        }
    }
    apply_plan(c, o, plan, format!("import certificate {}", sanitize(name))).await
}

/// `site list`: sites, releases, and which release a route serves.
async fn site_list(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let answer = c.ok(Method::GET, "/api/v1/sites", None).await?;
    if answer["enabled"] == false {
        return Err(Failure(
            exit::ERROR,
            "site uploads are off: the panel was started without --sites-dir".into(),
        ));
    }
    let mut out = Vec::new();
    for s in answer["sites"].as_array().into_iter().flatten() {
        for r in s["releases"].as_array().into_iter().flatten() {
            out.push(json!({
                "site": s["name"], "release": r["id"], "files": r["files"], "bytes": r["bytes"],
                "created": r["created"], "by": r["by"], "served": r["served"] == true,
                "content_digest": r["content_digest"],
            }));
        }
        if s["releases"].as_array().is_none_or(Vec::is_empty) {
            out.push(json!({"site": s["name"], "release": null, "served": false}));
        }
    }
    if o.json {
        println!("{}", json_line(&Value::Array(out)));
        return Ok(exit::OK);
    }
    if out.is_empty() {
        println!("no sites (upload one: site upload <site> <archive>)");
        return Ok(exit::OK);
    }
    println!(
        "{:<20} {:<24} {:>7} {:>12}  {:<19} STATE",
        "SITE", "RELEASE", "FILES", "BYTES", "CONTENT"
    );
    for r in &out {
        println!(
            "{:<20} {:<24} {:>7} {:>12}  {:<19} {}",
            sanitize(r["site"].as_str().unwrap_or_default()),
            sanitize(r["release"].as_str().unwrap_or("-")),
            plain(&r["files"]),
            plain(&r["bytes"]),
            short_digest(r["content_digest"].as_str()),
            if r["served"] == true { "served" } else { "-" }
        );
    }
    Ok(exit::OK)
}

/// `site upload`: one archive, one new release (nothing is served yet).
async fn site_upload(c: &Client, o: &Opts, site: &str, archive: &Path) -> Result<u8, Failure> {
    let bytes = read_small(archive, crate::sites::MAX_ARCHIVE, "archive")?;
    if bytes.is_empty() {
        return Err(Failure(
            exit::ERROR,
            format!("archive {}: empty", archive.display()),
        ));
    }
    let path = format!("/api/v1/sites/{}/releases", url_part(site));
    let a = c
        .call_typed(
            Method::POST,
            &path,
            Some(bytes),
            "application/octet-stream",
            std::time::Duration::from_secs(600),
        )
        .await?;
    let v = a.json().unwrap_or(Value::Null);
    if !a.status.is_success() {
        let code = match a.status.as_u16() {
            401 | 403 => exit::DENIED,
            409 | 429 => exit::CONFLICT,
            400 | 413 | 422 => exit::INVALID,
            _ => exit::ERROR,
        };
        let msg = v["error"].as_str().unwrap_or("the upload was refused");
        return Err(Failure(code, format!("site upload: {}", sanitize(msg))));
    }
    if o.json {
        println!("{}", json_line(&v));
    } else {
        println!(
            "release {} of {}: {} file(s), {} bytes{}; serve it with: site serve {} {} <route>",
            sanitize(v["id"].as_str().unwrap_or_default()),
            sanitize(site),
            plain(&v["files"]),
            plain(&v["bytes"]),
            match v["skipped"].as_u64() {
                Some(n) if n > 0 => format!(", {n} hidden entries left out"),
                _ => String::new(),
            },
            sanitize(site),
            sanitize(v["id"].as_str().unwrap_or_default()),
        );
    }
    Ok(exit::OK)
}

/// `site serve`: the route's action becomes a static root at the release,
/// applied as a new version (roll back with `config rollback`).
async fn site_serve(
    c: &Client,
    o: &Opts,
    site: &str,
    release: &str,
    route: &str,
) -> Result<u8, Failure> {
    let answer = c.ok(Method::GET, "/api/v1/sites", None).await?;
    let root = answer["sites"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["name"] == site)
        .flat_map(|s| s["releases"].as_array().into_iter().flatten())
        .find(|r| r["id"] == release)
        .and_then(|r| r["root"].as_str())
        .ok_or_else(|| {
            Failure(
                exit::ERROR,
                format!(
                    "no release {} of site {}",
                    sanitize(release),
                    sanitize(site)
                ),
            )
        })?
        .to_owned();
    let (running, have) = current(c).await?;
    let mut want = have.clone();
    let Some(r) = want["routes"]
        .as_array_mut()
        .and_then(|l| l.iter_mut().find(|r| r["id"] == route))
    else {
        return Err(Failure(
            exit::ERROR,
            format!("no route {}", sanitize(route)),
        ));
    };
    if !r["action"].is_object() {
        r["action"] = json!({});
    }
    r["action"]["type"] = json!("static");
    r["action"]["root"] = json!(root);
    if let Some(e) = server_validate(c, &want).await? {
        return Err(Failure(
            exit::INVALID,
            format!("route {}: {e}", sanitize(route)),
        ));
    }
    let changes = diff(&have, &want);
    if o.dry_run && !changes.is_empty() {
        dry_apply(c, &want, running).await?;
    }
    if o.dry_run || changes.is_empty() {
        print_changes(o, running, &changes);
        if !o.json {
            println!(
                "{}",
                if changes.is_empty() {
                    "already served"
                } else {
                    "dry run: nothing applied"
                }
            );
        }
        return Ok(exit::OK);
    }
    let note = o.note.clone().unwrap_or_else(|| {
        format!(
            "serve {} release {} on route {}",
            sanitize(site),
            sanitize(release),
            sanitize(route)
        )
    });
    let r = c
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": want, "base": running, "note": note})),
        )
        .await?;
    if o.json {
        println!(
            "{}",
            json!({"ok": true, "version": r["version"], "root": root})
        );
    } else {
        println!(
            "route {} serves {} {} (version {})",
            sanitize(route),
            sanitize(site),
            sanitize(release),
            plain(&r["version"])
        );
    }
    Ok(exit::OK)
}

/// `site delete`: a release, or a whole site, that no route serves.
async fn site_delete(
    c: &Client,
    o: &Opts,
    site: &str,
    release: Option<&str>,
) -> Result<u8, Failure> {
    if !o.yes {
        return Err(usage("site delete removes files: add --yes"));
    }
    let path = match release {
        Some(r) => format!("/api/v1/sites/{}/releases/{}", url_part(site), url_part(r)),
        None => format!("/api/v1/sites/{}", url_part(site)),
    };
    c.ok(Method::DELETE, &path, None).await?;
    if o.json {
        println!("{}", json_line(&json!({"ok": true})));
    } else {
        match release {
            Some(r) => println!("deleted release {} of {}", sanitize(r), sanitize(site)),
            None => println!("deleted site {}", sanitize(site)),
        }
    }
    Ok(exit::OK)
}

/// A path segment: site names and release ids are checked by the server,
/// but nothing reaches the path that could change it.
fn url_part(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn purge(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let tenant = o
        .tenant
        .clone()
        .ok_or_else(|| usage("cache purge: --tenant is required"))?;
    let kinds =
        usize::from(o.all) + usize::from(!o.urls.is_empty()) + usize::from(!o.tags.is_empty());
    if kinds != 1 {
        return Err(usage(
            "cache purge: give exactly one of --all, --url <u> or --tag <t> \
             (after `cache purge`, --url names a page: put the panel's --url before `cache`)",
        ));
    }
    if o.all && !o.yes {
        return Err(usage(
            "cache purge --all removes every cached page of the tenant or host; add --yes",
        ));
    }
    let body = json!({
        "tenant": tenant,
        "host": o.host,
        "all": o.all,
        "urls": o.urls,
        "tags": o.tags,
        "soft": o.soft,
    });
    let r = c
        .ok(Method::POST, "/api/v1/cache/purge", Some(&body))
        .await?;
    if o.json {
        println!("{}", json_line(&r));
    } else {
        println!("purge requested: {}", plain(&r));
    }
    Ok(exit::OK)
}

/// A Unix time as `YYYY-MM-DD HH:MM` (UTC); the raw value when it is not
/// a plausible time.
fn utc(t: i64) -> String {
    if !(0..=253_402_300_799).contains(&t) {
        return t.to_string();
    }
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

/// `security audit`: the audit log, newest first.
/// `alert list`: what is wrong now, then what was.
async fn alerts(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/alerts", None).await?;
    let open = v["open"].as_array().map(Vec::as_slice).unwrap_or_default();
    let critical = open.iter().any(|a| a["critical"] == true);
    let code = if critical { exit::CRITICAL } else { exit::OK };
    if o.json {
        println!("{}", json_line(&v));
        return Ok(code);
    }
    if open.is_empty() {
        println!("No open alerts.");
    }
    let when = |t: &Value| t.as_i64().map_or_else(|| "-".into(), utc);
    for a in open {
        println!(
            "{:<8} since {:<17} {}\n{:<8} {}",
            if a["critical"] == true {
                "critical"
            } else {
                "warning"
            },
            when(&a["opened_at"]),
            plain(&a["title"]),
            "",
            plain(&a["detail"]),
        );
    }
    for a in v["ended"].as_array().into_iter().flatten().take(20) {
        println!(
            "{:<8} until {:<17} {}",
            "solved",
            when(&a["ended_at"]),
            plain(&a["title"])
        );
    }
    if v["enabled"] != true {
        println!("Alerts are switched off in the panel (Settings, Alerts).");
    } else if v["told"] != true {
        println!("Nobody is told: set up email or a webhook in the panel (Settings).");
    }
    Ok(code)
}

async fn audit(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let limit = o.limit.unwrap_or(100);
    let v = c
        .ok(Method::GET, &format!("/api/v1/audit?limit={limit}"), None)
        .await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    println!(
        "{:<17} {:<24} {:<28} {:<24} IP",
        "WHEN (UTC)", "ACTOR", "ACTION", "TARGET"
    );
    for e in v.as_array().into_iter().flatten() {
        println!(
            "{:<17} {:<24} {:<28} {:<24} {}",
            e["at"].as_i64().map_or_else(|| "-".into(), utc),
            plain(&e["actor"]),
            plain(&e["action"]),
            plain(&e["target"]),
            plain(&e["ip"]),
        );
    }
    Ok(exit::OK)
}

/// The order Doctor findings are listed in: what needs attention first.
fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "warning" => 1,
        "recommendation" => 2,
        "unknown" => 3,
        _ => 4,
    }
}

/// `diagnostics run`: Doctor on the running gateway through the panel.
/// Passed checks are counted, listed only with `--all`.
async fn diagnostics(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let body = json!({"domain": o.domain});
    let v = c
        .ok(Method::POST, "/api/v1/doctor/run", Some(&body))
        .await?;
    let findings: Vec<&Value> = v["report"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let critical = findings.iter().any(|f| f["severity"] == "critical");
    if o.json {
        println!("{}", json_line(&v));
    } else {
        let mut shown: Vec<&&Value> = findings
            .iter()
            .filter(|f| o.all || f["severity"] != "passed")
            .collect();
        shown.sort_by_key(|f| severity_rank(f["severity"].as_str().unwrap_or("")));
        println!("Doctor on version {}", plain(&v["version"]));
        let count = |s: &str| findings.iter().filter(|f| f["severity"] == s).count();
        println!(
            "{} critical · {} warning · {} recommendation · {} unknown · {} passed",
            count("critical"),
            count("warning"),
            count("recommendation"),
            count("unknown"),
            count("passed")
        );
        if !shown.is_empty() {
            println!();
            println!(
                "{:<15} {:<9} {:<28} {:<4} FINDING",
                "SEVERITY", "CHECK", "SUBJECT", "FIX"
            );
        }
        for f in shown {
            println!(
                "{:<15} {:<9} {:<28} {:<4} {}",
                plain(&f["severity"]),
                plain(&f["id"]),
                plain(&f["subject"]),
                if f["auto_fix"] == true { "yes" } else { "-" },
                plain(&f["title"]),
            );
        }
    }
    Ok(if critical { exit::CRITICAL } else { exit::OK })
}

/// `diagnostics fix`: the preview of one finding's change; with `--yes`
/// that exact preview (bound to the version and the gateway's generation
/// by its digest) is applied.
async fn diagnostics_fix(c: &Client, o: &Opts, check: &str, subject: &str) -> Result<u8, Failure> {
    let base = match o.base {
        Some(b) => b,
        None => current(c)
            .await?
            .0
            .ok_or_else(|| Failure(exit::ERROR, "no configuration has been applied yet".into()))?,
    };
    let body = json!({"base": base, "id": check, "subject": subject});
    let p = c
        .ok(Method::POST, "/api/v1/doctor/preview", Some(&body))
        .await?;
    let plan = &p["plan"];
    if !o.json || !o.yes || o.dry_run {
        if o.json {
            println!("{}", json_line(&p));
        } else {
            println!("{check} on {} (version {base}):", sanitize(subject));
            for e in plan["edits"].as_array().into_iter().flatten() {
                println!(
                    "  {}  {} -> {}",
                    plain(&e["pointer"]),
                    plain(&e["before"]),
                    plain(&e["after"])
                );
            }
            for e in plan["errors"].as_array().into_iter().flatten() {
                println!("  invalid: {}", plain(e));
            }
        }
    }
    if plan["valid"] != true {
        return Ok(exit::INVALID);
    }
    if !o.yes || o.dry_run {
        if !o.json {
            println!("nothing applied (add --yes to apply this preview)");
        }
        return Ok(exit::OK);
    }
    let mut body = body;
    body["digest"] = p["digest"].clone();
    body["confirm"] = Value::Bool(true);
    let r = c
        .ok(Method::POST, "/api/v1/doctor/apply", Some(&body))
        .await?;
    if o.json {
        println!("{}", json_line(&r));
    } else {
        println!("applied as version {}", plain(&r["version"]));
    }
    Ok(exit::OK)
}

fn count(v: &Value, class: &str) -> u64 {
    v["requests"][class].as_u64().unwrap_or(0)
}

/// `traffic routes`: totals since the gateway started.
async fn traffic_routes(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/traffic/routes", None).await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    println!(
        "{:<28} {:>10} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "ROUTE", "TOTAL", "2XX", "3XX", "4XX", "5XX", "P50 MS", "P95 MS"
    );
    let ms = |x: &Value| x.as_f64().map_or_else(|| "-".into(), |m| format!("{m:.1}"));
    for r in v["routes"].as_array().into_iter().flatten() {
        println!(
            "{:<28} {:>10} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
            sanitize(crate::traffic::shown_route(r)),
            r["total"].as_u64().unwrap_or(0),
            count(r, "2xx"),
            count(r, "3xx"),
            count(r, "4xx"),
            count(r, "5xx"),
            ms(&r["p50_ms"]),
            ms(&r["p95_ms"]),
        );
    }
    Ok(exit::OK)
}

/// Requests and 5xx per second per route between two traffic readings;
/// a route whose counters went down (the gateway restarted) is left out.
fn rates(before: &Value, after: &Value) -> Vec<(String, f64, f64)> {
    let ms = |v: &Value| v["at_ms"].as_u64().unwrap_or(0);
    #[allow(clippy::cast_precision_loss)] // milliseconds far below 2^52
    let secs = ms(after).saturating_sub(ms(before)) as f64 / 1000.0;
    if secs <= 0.0 {
        return Vec::new();
    }
    let old: std::collections::HashMap<&str, &Value> = before["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| Some((r["route"].as_str()?, r)))
        .collect();
    after["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let name = r["route"].as_str()?;
            let zero = json!({});
            let o = old.get(name).copied().unwrap_or(&zero);
            let total = r["total"]
                .as_u64()?
                .checked_sub(o["total"].as_u64().unwrap_or(0))?;
            let five = count(r, "5xx").checked_sub(count(o, "5xx"))?;
            #[allow(clippy::cast_precision_loss)] // counts far below 2^52
            Some((
                sanitize(crate::traffic::shown_route(r)),
                total as f64 / secs,
                five as f64 / secs,
            ))
        })
        .collect()
}

/// `traffic rates`: two readings `--interval` seconds apart.
async fn traffic_rates(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let wait = o.interval.unwrap_or(5);
    let before = c.ok(Method::GET, "/api/v1/traffic/routes", None).await?;
    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    let after = c.ok(Method::GET, "/api/v1/traffic/routes", None).await?;
    let r = rates(&before, &after);
    if o.json {
        let list: Vec<Value> = r
            .iter()
            .map(|(n, rps, fps)| json!({"route": n, "requests_per_second": rps, "errors_5xx_per_second": fps}))
            .collect();
        println!(
            "{}",
            json_line(&json!({"interval_seconds": wait, "routes": list}))
        );
        return Ok(exit::OK);
    }
    println!("{:<28} {:>10} {:>10}", "ROUTE", "REQ/S", "5XX/S");
    for (n, rps, fps) in r {
        println!("{n:<28} {rps:>10.2} {fps:>10.2}");
    }
    Ok(exit::OK)
}

/// The question of `traffic requests`, before anything was answered.
fn requests_question(o: &Opts) -> Value {
    let mut filter = serde_json::Map::new();
    let status = o
        .status_class
        .clone()
        .or_else(|| o.status.map(|s| s.to_string()));
    for (name, v) in [
        ("route", &o.route),
        ("host", &o.host),
        ("path", &o.path),
        ("client", &o.client),
        ("method", &o.method),
        ("status", &status),
    ] {
        if let Some(v) = v {
            filter.insert(name.into(), json!(v));
        }
    }
    if let Some(ms) = o.slow {
        filter.insert("min_ms".into(), json!(ms));
    }
    for (name, on) in [("refused", o.refused), ("unmatched", o.unmatched)] {
        if on {
            filter.insert(name.into(), json!(true));
        }
    }
    json!({"node": o.node, "filter": filter})
}

/// One request in a line: when, status, how long, from whom, what, where
/// to, and why the gateway refused it.
fn request_line(r: &Value) -> String {
    let secs = r["at_ms"].as_u64().unwrap_or(0) / 1000 % 86_400;
    let went = match (r["reason"].as_str(), r["upstream"].as_str()) {
        (Some(why), _) => format!("refused: {}", sanitize(why)),
        (None, Some(_)) => format!("{} -> {}", plain(&r["upstream"]), plain(&r["target"])),
        (None, None) => "answered by the gateway".into(),
    };
    let cache = r["cache"]
        .as_str()
        .map_or_else(String::new, |c| format!(" [cache {}]", sanitize(c)));
    format!(
        "{:02}:{:02}:{:02} {:>3} {:>8} {:<15} {} {}{}  ({}; {went}){cache}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        r["status"].as_u64().unwrap_or(0),
        format!("{:.1}ms", r["ms"].as_f64().unwrap_or(0.0)),
        plain(&r["client"]),
        plain(&r["method"]),
        plain(&r["host"]),
        plain(&r["path"]),
        r["route"]
            .as_str()
            .map_or_else(|| crate::traffic::NO_ROUTE.to_owned(), sanitize),
    )
}

/// `traffic requests`: asks every two seconds, which keeps the gateway
/// keeping them, until Ctrl-C or `--limit`.
async fn traffic_requests(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let mut q = requests_question(o);
    let mut left = o.limit.map(u64::from);
    if !o.json {
        eprintln!("Watching (times in UTC). Ctrl-C ends it.");
    }
    loop {
        let v = c.ok(Method::POST, "/api/v1/requests", Some(&q)).await?;
        for r in v["requests"].as_array().into_iter().flatten() {
            if o.json {
                println!("{}", json_line(r));
            } else {
                println!("{}", request_line(r));
            }
            if let Some(n) = left.as_mut() {
                *n -= 1;
                if *n == 0 {
                    return Ok(exit::OK);
                }
            }
        }
        if let Some(n) = v["missed"].as_u64().filter(|n| *n > 0) {
            eprintln!("({n} more not shown; a filter shows fewer requests completely)");
        }
        q["after"] = v["last"].clone();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// `container labels`: the Docker labels for a container, built by the
/// server; printed as labels, Compose or `docker run` text.
async fn container_labels(c: &Client, o: &Opts, hosts: &[&str]) -> Result<u8, Failure> {
    let pick =
        |v: &Option<String>, allowed: &[&str], name: &str| -> Result<Option<String>, Failure> {
            match v {
                Some(x) if !allowed.contains(&x.as_str()) => {
                    Err(usage(&format!("{name}: one of {}", allowed.join(", "))))
                }
                other => Ok(other.clone()),
            }
        };
    let tls = pick(&o.tls, &["auto", "acme", "file", "off"], "--tls")?;
    let cache = pick(&o.cache, &["none", "static", "wordpress"], "--cache")?;
    let format = pick(&o.format, &["labels", "compose", "docker-run"], "--format")?;
    let mut body = json!({
        "hosts": hosts,
        "port": o.port,
        "path": o.path,
        "strip_path": o.strip_path,
        "network": o.network,
        "compress": o.compress,
    });
    if let Some(t) = tls {
        body["tls"] = json!(t);
    }
    if let Some(x) = cache {
        body["cache"] = json!(x);
    }
    let v = c
        .ok(Method::POST, "/api/v1/containers/labels", Some(&body))
        .await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    match format.as_deref() {
        Some("compose") => println!("{}", sanitize(v["compose"].as_str().unwrap_or(""))),
        Some("docker-run") => println!("{}", sanitize(v["docker_run"].as_str().unwrap_or(""))),
        _ => {
            for (k, x) in v["labels"].as_object().into_iter().flatten() {
                println!("{}={}", sanitize(k), plain(x));
            }
        }
    }
    Ok(exit::OK)
}

fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => sanitize(s),
        Value::Null => "-".into(),
        other => sanitize(&other.to_string()),
    }
}

/// One difference between two documents, at a JSON-pointer-like path.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Change {
    pub path: String,
    /// `added`, `removed` or `changed`.
    pub op: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
}

/// Structural difference from `old` to `new`. Arrays of objects that all
/// carry a string `id` are matched by id (so reordering routes is one
/// change, not many); other arrays by position. Values are redacted the
/// same way the panel redacts them for readers.
pub fn diff(old: &Value, new: &Value) -> Vec<Change> {
    let mut old = old.clone();
    let mut new = new.clone();
    crate::guard::redact(&mut old);
    crate::guard::redact(&mut new);
    let mut out = Vec::new();
    walk("", &old, &new, &mut out);
    out
}

fn ids(a: &[Value]) -> Option<Vec<&str>> {
    let ids: Option<Vec<&str>> = a
        .iter()
        .map(|v| v.get("id").and_then(Value::as_str))
        .collect();
    let ids = ids?;
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    (sorted.len() == ids.len()).then_some(ids)
}

fn escape(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

fn walk(path: &str, old: &Value, new: &Value, out: &mut Vec<Change>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, va) in a {
                let p = format!("{path}/{}", escape(k));
                match b.get(k) {
                    Some(vb) => walk(&p, va, vb, out),
                    None => out.push(Change {
                        path: p,
                        op: "removed",
                        old: Some(va.clone()),
                        new: None,
                    }),
                }
            }
            for (k, vb) in b {
                if !a.contains_key(k) {
                    out.push(Change {
                        path: format!("{path}/{}", escape(k)),
                        op: "added",
                        old: None,
                        new: Some(vb.clone()),
                    });
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => match (ids(a), ids(b)) {
            (Some(ia), Some(ib)) => {
                for (i, id) in ia.iter().enumerate() {
                    let p = format!("{path}[id={}]", escape(id));
                    match ib.iter().position(|x| x == id) {
                        Some(j) => walk(&p, &a[i], &b[j], out),
                        None => out.push(Change {
                            path: p,
                            op: "removed",
                            old: Some(a[i].clone()),
                            new: None,
                        }),
                    }
                }
                for (j, id) in ib.iter().enumerate() {
                    if !ia.contains(id) {
                        out.push(Change {
                            path: format!("{path}[id={}]", escape(id)),
                            op: "added",
                            old: None,
                            new: Some(b[j].clone()),
                        });
                    }
                }
                let order_a: Vec<&&str> = ia.iter().filter(|x| ib.contains(x)).collect();
                let order_b: Vec<&&str> = ib.iter().filter(|x| ia.contains(x)).collect();
                if order_a != order_b {
                    out.push(Change {
                        path: format!("{path}[order]"),
                        op: "changed",
                        old: Some(json!(order_a)),
                        new: Some(json!(order_b)),
                    });
                }
            }
            _ => {
                for i in 0..a.len().max(b.len()) {
                    let p = format!("{path}/{i}");
                    match (a.get(i), b.get(i)) {
                        (Some(x), Some(y)) => walk(&p, x, y, out),
                        (Some(x), None) => out.push(Change {
                            path: p,
                            op: "removed",
                            old: Some(x.clone()),
                            new: None,
                        }),
                        (None, Some(y)) => out.push(Change {
                            path: p,
                            op: "added",
                            old: None,
                            new: Some(y.clone()),
                        }),
                        (None, None) => {}
                    }
                }
            }
        },
        _ => out.push(Change {
            path: if path.is_empty() {
                "/".into()
            } else {
                path.into()
            },
            op: "changed",
            old: Some(old.clone()),
            new: Some(new.clone()),
        }),
    }
}

fn print_changes(o: &Opts, version: Option<i64>, changes: &[Change]) {
    if o.json {
        println!(
            "{}",
            json_line(
                &json!({"running_version": version, "changes": changes, "drift": !changes.is_empty()})
            )
        );
        return;
    }
    if changes.is_empty() {
        println!("no differences");
        return;
    }
    for c in changes {
        let short = |v: &Option<Value>| {
            v.as_ref()
                .map(|v| {
                    let s = sanitize(&v.to_string());
                    if s.chars().count() > 120 {
                        format!("{}…", s.chars().take(120).collect::<String>())
                    } else {
                        s
                    }
                })
                .unwrap_or_default()
        };
        match c.op {
            "added" => println!("+ {} = {}", c.path, short(&c.new)),
            "removed" => println!("- {} (was {})", c.path, short(&c.old)),
            _ => println!("~ {}: {} → {}", c.path, short(&c.old), short(&c.new)),
        }
    }
    println!("{} difference(s)", changes.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_takes_method_and_headers() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let o = parse(&args(&[
            "route", "explain", "a.test", "/x", "--method", "POST", "--header", "x-a=1=2",
        ]))
        .unwrap();
        let r = explain_request(&o, "a.test", "/x").unwrap();
        assert_eq!(r["method"], "POST");
        assert_eq!(r["headers"]["x-a"], "1=2");
        let bad = parse(&args(&["route", "explain", "a", "/", "--header", "nope"])).unwrap();
        assert!(explain_request(&bad, "a", "/").is_err());
    }

    #[test]
    fn validation_errors_are_listed_one_per_line() {
        let r = serde_json::json!({"valid": false, "error": "2 problems", "errors": [
            {"path": "routes[0].hosts", "message": "bad host\u{1b}[31m"},
            {"path": "", "message": "no listener"}
        ]});
        assert_eq!(
            validation_text(&r),
            "the configuration is not valid:\n  routes[0].hosts: bad host [31m\n  no listener"
        );
        let plain = serde_json::json!({"valid": false, "error": "not JSON"});
        assert_eq!(validation_text(&plain), "not JSON");
    }

    #[test]
    fn app_setup_builds_the_preset_request() {
        let args = |v: &[&str]| parse(&v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        let o = args(&["--root", "/srv/wp", "--fpm", "unix:/run/php/fpm.sock"]).unwrap();
        assert_eq!(
            app_request(&o, "site", "wordpress").unwrap(),
            json!({"route": "site", "app": "wordpress", "root": "/srv/wp",
                   "fpm": "unix:/run/php/fpm.sock"})
        );
        let o = args(&["--upstream", "api"]).unwrap();
        assert_eq!(
            app_request(&o, "site", "node").unwrap(),
            json!({"route": "site", "app": "node", "upstream": "api"})
        );
        assert!(app_request(&o, "site", "rails").is_err());
    }

    #[test]
    fn domain_add_builds_the_plan_request() {
        let args = |v: &[&str]| parse(&v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        let o = args(&["domain", "add", "example.com", "--upstream", "app"]).unwrap();
        assert_eq!(
            domain_request(&o, "example.com").unwrap(),
            json!({"domain": "example.com", "canonical": "www", "https": true,
                   "redirect_status": 308, "upstream": "app"})
        );
        let o = args(&[
            "--target",
            "10.0.0.5:80",
            "--canonical",
            "apex",
            "--no-https",
            "--status",
            "302",
        ])
        .unwrap();
        let r = domain_request(&o, "example.com").unwrap();
        assert_eq!(
            (
                r["canonical"].as_str(),
                r["https"].as_bool(),
                r["redirect_status"].as_u64()
            ),
            (Some("apex"), Some(false), Some(302))
        );
        assert_eq!(r["target"], "10.0.0.5:80");
        assert!(r.get("tenant").is_none(), "{r}");
        // The tenant of the first domain on an empty installation is sent.
        let o = args(&["--target", "10.0.0.5:80", "--tenant", "acme"]).unwrap();
        assert_eq!(domain_request(&o, "example.com").unwrap()["tenant"], "acme");
        assert!(
            domain_request(&args(&[]).unwrap(), "x").is_err(),
            "no upstream or target"
        );
        assert!(
            domain_request(&args(&["--upstream", "a", "--target", "b:1"]).unwrap(), "x").is_err()
        );
        assert!(
            domain_request(
                &args(&["--upstream", "a", "--canonical", "w"]).unwrap(),
                "x"
            )
            .is_err()
        );
        assert!(args(&["--status", "x"]).is_err());
        assert!(args(&["--status", "5é"]).is_err());
        let o = args(&["domain", "add", "a.test", "--status", "5xx"]).unwrap();
        assert!(domain_request(&o, "a.test").is_err());
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn equal_documents_have_no_changes() {
        let a = json!({"routes": [{"id": "a", "hosts": ["x"]}], "n": 1});
        assert!(diff(&a, &a.clone()).is_empty());
    }

    #[test]
    fn routes_are_matched_by_id_not_position() {
        let a = json!({"routes": [{"id": "a", "p": 1}, {"id": "b", "p": 2}]});
        let b = json!({"routes": [{"id": "b", "p": 2}, {"id": "a", "p": 3}]});
        let d = diff(&a, &b);
        assert_eq!(d.len(), 2, "{d:?}");
        assert_eq!(d[0].path, "/routes[id=a]/p");
        assert_eq!(d[1].path, "/routes[order]");
    }

    #[test]
    fn added_and_removed_keys_and_items_are_reported() {
        let a = json!({"x": 1, "routes": [{"id": "a"}]});
        let b = json!({"y": 2, "routes": [{"id": "b"}]});
        let ops: Vec<(String, &str)> = diff(&a, &b).into_iter().map(|c| (c.path, c.op)).collect();
        assert!(ops.contains(&("/x".into(), "removed")));
        assert!(ops.contains(&("/y".into(), "added")));
        assert!(ops.contains(&("/routes[id=a]".into(), "removed")));
        assert!(ops.contains(&("/routes[id=b]".into(), "added")));
    }

    #[test]
    fn keys_with_slashes_are_escaped() {
        let d = diff(&json!({"a/b": 1}), &json!({"a/b": 2}));
        assert_eq!(d[0].path, "/a~1b");
    }

    #[test]
    fn password_hashes_never_appear_in_a_diff() {
        let a = json!({"auth": {"hash": "$argon2id$old"}});
        let b = json!({"auth": {"hash": "$argon2id$new"}});
        let text = serde_json::to_string(&diff(&a, &b)).unwrap();
        assert!(!text.contains("argon2id"), "{text}");
    }

    #[test]
    fn management_words_never_take_the_host_commands() {
        // `serve`, `user`, `backup` and `gateway check` act on the panel's
        // own host and data directory; a management word of the same
        // name would take them over.
        for w in ["serve", "user", "backup", "gateway", "setup", "manage"] {
            assert!(!COMMANDS.contains(&w), "{w}");
        }
    }

    #[test]
    fn tokens_are_never_taken_as_arguments() {
        let e = parse(&s(&["status", "--token", "abc"])).unwrap_err();
        assert!(e.contains("--token-file"), "{e}");
    }

    #[test]
    fn options_and_words_are_separated() {
        let o = parse(&s(&[
            "config",
            "apply",
            "f.json",
            "--dry-run",
            "--base",
            "7",
        ]))
        .unwrap();
        assert_eq!(o.rest, s(&["config", "apply", "f.json"]));
        assert!(o.dry_run);
        assert_eq!(o.base, Some(7));
        assert!(parse(&s(&["--base", "x"])).is_err());
        assert!(parse(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn certificate_and_site_options_parse_and_names_stay_in_their_segment() {
        let o = parse(&s(&[
            "certificate",
            "import",
            "x",
            "--cert",
            "c.pem",
            "--key",
            "k.pem",
            "--hosts",
            "a.test, b.test",
            "--hosts",
            "c.test",
            "--default",
        ]))
        .unwrap();
        assert_eq!(o.hosts, s(&["a.test", "b.test", "c.test"]));
        assert!(o.default_cert);
        assert_eq!(o.cert.as_deref(), Some(Path::new("c.pem")));
        assert!(matches!(
            import_request(&parse(&s(&[])).unwrap(), "x"),
            Err(Failure(exit::USAGE, _))
        ));
        assert_eq!(url_part("docs-1_a.b"), "docs-1_a.b");
        assert_eq!(url_part("../x?y#z/"), "..%2Fx%3Fy%23z%2F");
    }

    #[test]
    fn url_after_cache_purge_names_a_page() {
        let o = reparse_purge_urls(&s(&[
            "--url",
            "https://admin.example.com",
            "cache",
            "purge",
            "--tenant",
            "t",
            "--url",
            "https://site.example.com/a",
        ]))
        .unwrap();
        assert_eq!(o.url.as_deref(), Some("https://admin.example.com"));
        assert_eq!(o.urls, s(&["https://site.example.com/a"]));
    }

    #[test]
    fn api_errors_map_to_stable_exit_statuses() {
        let f = |status| {
            Failure::from(ClientError::Api {
                status,
                message: "m".into(),
            })
            .0
        };
        assert_eq!(f(401), exit::DENIED);
        assert_eq!(f(403), exit::DENIED);
        assert_eq!(f(409), exit::CONFLICT);
        assert_eq!(f(422), exit::INVALID);
        assert_eq!(f(500), exit::ERROR);
    }

    #[test]
    fn exports_are_written_atomically_with_private_mode() {
        let dir = std::env::temp_dir().join(format!("pgw-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("gateway.json");
        write_new(&p, b"{}\n").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"{}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watched_requests_are_asked_for_and_shown_in_a_line() {
        let args = |v: &[&str]| parse(&v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        let o = args(&[
            "traffic",
            "requests",
            "--host",
            "shop",
            "--status",
            "5xx",
            "--slow",
            "250",
            "--refused",
            "--node",
            "eu-2",
        ])
        .unwrap();
        assert_eq!(
            requests_question(&o),
            json!({"node": "eu-2", "filter": {"host": "shop", "status": "5xx",
                   "min_ms": 250, "refused": true}})
        );
        let o = args(&["traffic", "requests", "--status", "404", "--unmatched"]).unwrap();
        assert_eq!(
            requests_question(&o)["filter"],
            json!({"status": "404", "unmatched": true})
        );
        let mut r = json!({"at_ms": 3_723_000, "status": 200, "ms": 4.25, "client": "203.0.113.7",
            "method": "GET", "host": "shop.test", "path": "/a\u{1b}[31m", "route": "shop",
            "upstream": "app", "target": "10.0.0.5:80", "cache": "MISS"});
        let line = request_line(&r);
        assert_eq!(
            line,
            format!(
                "01:02:03 200    4.2ms 203.0.113.7     GET shop.test{}  (shop; app -> 10.0.0.5:80) [cache MISS]",
                sanitize("/a\u{1b}[31m")
            )
        );
        assert!(!line.contains('\u{1b}'));
        r["reason"] = json!("over the route's rate limit");
        assert!(request_line(&r).contains("refused: over the route's rate limit"));
    }
}
