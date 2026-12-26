//! Management commands over the management API: everything the panel and
//! the terminal manage (configuration, routes, upstreams, domains,
//! certificates, middleware, sites, cache, rollouts, nodes, Doctor,
//! traffic, security, settings); `--help` lists them.
//!
//! They use [`crate::client`], so the API's authorization, validation,
//! guards, optimistic locking and audit apply exactly as in the panel.
//! Output is plain text, or JSON with `--json`. Exit statuses are stable
//! (see [`exit`]) so scripts and GitOps pipelines can rely on them.

use crate::client::{
    Client, ClientError, Target, json_line, json_shown, sanitize, sanitize_lines, unknown_word,
};
use http::Method;
use ployrix_gateway_config::without_credentials;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

mod domain;
mod dry_run;
mod edit;
mod views;

use dry_run::{
    Open, PERMISSIONS, SECRET_PATHS, dry_apply, dry_run, refuse_words, validate_as_shown,
};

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
Management commands (as root on the gateway's own server; from elsewhere with
--url and an API token):

  status                                  gateway status and generation
  config validate <file>                  validate a configuration document
  config diff <file>                      running configuration vs file (exit 5 on drift)
  config apply <file> [--dry-run] [--note <text>] [--base <version>] [--without-panel]
                                          the file becomes the whole configuration: start from
                                          `config export`. One that leaves out the panel's own
                                          routes is refused, unless --without-panel says so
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
  domain add <name> (--target <address> | --upstream <id> | --redirect-to <url>)
             [--keep path|query|none] [--canonical www|apex|none] [--no-https]
             [--status 301|302|307|308] [--tenant <t>] [--dry-run]
             [--agree-tos [--email <address>] [--staging]]
                                          a site with HTTPS, its certificate and its www. name,
                                          or other settings for one that is there: what was set
                                          on its routes stays. A target is 10.0.0.5:8080,
                                          app:3000, or 3000 for the gateway's own machine
                                          (several: 'a:80,b:80'), or a folder with the site's
                                          files (/srv/www); --redirect-to sends its visitors to
                                          another website instead, each page to the same page
                                          there, or all of them to one: with --keep none (query:
                                          passing on what follows a ?), or where the URL has a
                                          path; --agree-tos accepts Let's Encrypt's terms of
                                          service and turns automatic certificates on, which the
                                          first domain with HTTPS needs
  domain remove <name> [--dry-run] [--yes]
                                          a site that `domain add` or a wizard made goes, with its
                                          routes, its certificates and the upstream it brought;
                                          what else was made for the name stays and is named.
                                          Shows it and asks first; --yes does not ask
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
                                          let a route serve a release (a new version)
  site delete <site> [<release>] --yes    remove a release, or a site, that nothing serves
  cache purge --tenant <t> --host <h> --url <path>… [--soft]
                                          remove pages of a site from the cache; with --soft
                                          each is served until its new version is there
                                          (the panel's own --url goes before `purge`)
  cache purge --tenant <t> [--host <h>] (--all --yes | --tag <t>… [--soft])
                                          remove everything, or what carries a tag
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
  migrate nginx|traefik|caddy <file> [--tenant <t>] [--dry-run]
             [--agree-tos [--email <address>] [--staging]]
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
                                          (problems first; exit 7 when something is critical)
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
  user list | create <email> --role <owner|administrator|operator|viewer>
       | reset-password <email> | reset-2fa <email> | revoke-sessions <email>
       | disable <email> | enable <email> | remove <email> [--yes]
                                          the panel's accounts (as root on the panel's server,
                                          as the next three are)
  backup create | list | verify <file> | restore <file>
                                          the panel's accounts, key and history in one file;
                                          stop the panel before a restore
  node add <name> --address <addr:port|unix:/path> --gateway-token-file <file>
       | remove <name> | invite <name> --address <host:port>
                                          further gateways the panel keeps up to date; an invite
                                          is a code for one node, good once and for 30 minutes
  node enroll --panel <https://url> | renew
                                          on the further gateway itself: joins the panel with an
                                          invite, or gets its next certificate
  doctor [--config <file>] [--domain <name>]
                                          read-only checks of this server (`doctor --help`)
  setup                                   install the gateway on this server, with its panel or
                                          managed in the terminal
  manage                                  sites, certificates and all the rest, in this terminal
  update                                  replace the installed version with a newer one
  uninstall                               remove it from this server

Options of the commands that talk to the panel:
  --url <url>          management URL [$PLOYRIX_GATEWAY_URL or http://127.0.0.1:9443]
  --token-file <path>  file holding an API token (mode 600) [$PLOYRIX_GATEWAY_TOKEN_FILE]
                       or set $PLOYRIX_GATEWAY_TOKEN; tokens are never taken as arguments
  --ca-file <path>     extra CA certificate(s) for an HTTPS management URL
  --json               machine-readable output

Exit status: 0 ok, 1 error, 2 usage, 3 invalid configuration, 4 conflict
(stale version), 5 drift found by `config diff`, 6 permission denied,
7 a critical finding from `security posture`, `diagnostics run` or
`alert list`.";

/// The three parts of [`USAGE`]: what the commands are, each of them, and
/// the options and exit codes.
fn usage_parts() -> [&'static str; 3] {
    let (intro, rest) = USAGE.split_once("\n\n").unwrap_or_default();
    let (commands, options) = rest.split_once("\n\n").unwrap_or_default();
    [intro, commands, options]
}

/// The lines of [`USAGE`] about the commands that start with all of `words`.
fn entries_of(words: &[&str]) -> Vec<String> {
    let [_, commands, _] = usage_parts();
    // An entry starts two columns in, and what belongs to it further right.
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for line in commands.lines() {
        match entries.last_mut() {
            Some(entry) if line.starts_with("   ") => entry.push(line),
            _ => entries.push(vec![line]),
        }
    }
    let found = entries.iter().filter(|entry| {
        let mut named = entry[0].split_whitespace();
        !words.is_empty() && words.iter().all(|w| named.next() == Some(w))
    });
    found.map(|entry| entry.join("\n")).collect()
}

/// The lines of [`USAGE`] about the command that starts with `words`, or
/// about its neighbours when there is none like it.
fn lines_about(words: &[&str]) -> Option<String> {
    let both = entries_of(words.get(..2).unwrap_or_default());
    let found = if both.is_empty() {
        entries_of(words.get(..1).unwrap_or_default())
    } else {
        both
    };
    (!found.is_empty()).then(|| found.join("\n"))
}

/// The answer to `domain --help`: what [`USAGE`] says about the command
/// that starts with `words`, or all of it when there is none.
pub fn help(words: &[&str]) -> String {
    let [intro, _, options] = usage_parts();
    match lines_about(words) {
        Some(about) => format!(
            "{intro}\n\n{about}\n\n{options}\n\n`ployrix-gateway commands` lists every command."
        ),
        None => USAGE.into(),
    }
}

/// The same for a command that works on the panel's own files. It does not
/// take the options of those that talk to the panel.
pub fn help_here(words: &[&str]) -> String {
    let about = lines_about(words).unwrap_or_default();
    format!(
        "{about}\n\n`ployrix-gateway-admin --help` has the options, `ployrix-gateway commands` lists every command."
    )
}

/// What follows an error about how a command was written: how it goes.
fn how_it_goes(words: &[&str]) -> String {
    match lines_about(words) {
        Some(about) => format!("{about}\n\nWith --help: the options every command has."),
        None => "`ployrix-gateway commands` lists every command.".into(),
    }
}

/// What is wrong with `words`, which are none of the commands.
fn no_command(words: &[&str]) -> String {
    let named = |n: usize| {
        let start = words.get(..n).filter(|start| !start.is_empty())?;
        // (An address can be in the place of a word, with a password.)
        let shown: Vec<_> = start.iter().map(|w| without_credentials(w)).collect();
        Some((shown.join(" "), !entries_of(start).is_empty()))
    };
    match (named(1), named(2)) {
        (_, Some((command, true))) => {
            format!("`{command}` lacks something, or was given something it does not take")
        }
        (Some((_, true)), Some((command, false))) => format!("there is no `{command}`"),
        (Some((command, true)), None) => format!("`{command}` alone does nothing"),
        _ => "there is no such command".into(),
    }
}

/// Commands this module handles (dispatched before the panel's parser).
pub const COMMANDS: &[&str] = &[
    "commands",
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
    agree_tos: bool,
    email: Option<String>,
    staging: bool,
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
    redirect_to: Option<String>,
    keep: Option<String>,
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
    without_panel: bool,
    rest: Vec<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            // (The next option is not its value: `--note --dry-run` would
            // apply what was only to be looked at.)
            it.next()
                .filter(|v| !v.starts_with("--"))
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
            "--agree-tos" => o.agree_tos = true,
            "--email" => o.email = Some(val("--email")?),
            "--staging" => o.staging = true,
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
            "--redirect-to" => o.redirect_to = Some(val("--redirect-to")?),
            "--keep" => o.keep = Some(val("--keep")?),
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
            "--without-panel" => o.without_panel = true,
            "--header" => o.headers.push(val("--header")?),
            s if matches!(s.split('=').next(), Some("--token" | "-token")) => {
                return Err(
                    "tokens are not taken as arguments (they end up in shell history \
                            and process lists); use --token-file or $PLOYRIX_GATEWAY_TOKEN"
                        .into(),
                );
            }
            s if s.len() > 1 && s.starts_with('-') => {
                return Err(unknown_word(s, |option| parse(&[option.to_owned()])));
            }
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
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    if words.first() == Some(&"commands") {
        println!("{USAGE}");
        return exit::OK;
    }
    if words.iter().any(|a| matches!(*a, "--help" | "-h")) {
        println!("{}", help(&words));
        return exit::OK;
    }
    // (Looked for in what was typed: with a wrong option nothing is parsed.)
    let json = words.contains(&"--json");
    let mut o = match parse(args) {
        Ok(o) => o,
        Err(e) => return failed(json, &words, usage(&e)),
    };
    // `cache purge --url <u>` reads naturally; `--url` is also the
    // management URL, so after `cache purge` it names a page to purge.
    if o.rest.first().map(String::as_str) == Some("cache") {
        o = match reparse_purge_urls(args) {
            Ok(o) => o,
            Err(e) => return failed(json, &words, usage(&e)),
        };
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return failed(json, &words, Failure(exit::ERROR, e.to_string())),
    };
    match rt.block_on(run(o)) {
        Ok(code) => code,
        Err(f) => failed(json, &words, f),
    }
}

/// Says why the command did not do its work; returns the exit status.
fn failed(json: bool, words: &[&str], Failure(code, msg): Failure) -> u8 {
    if json {
        println!(
            "{}",
            json_line(&json!({"ok": false, "error": msg, "exit": code}))
        );
    } else {
        eprintln!("error: {msg}");
        if code == exit::USAGE {
            eprintln!("\n{}", how_it_goes(words));
        }
    }
    code
}

/// `--url` before `purge` is the management URL; after it, a page to purge.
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
    Failure(exit::USAGE, msg.to_owned())
}

/// Commands that change something and cannot say beforehand what.
const WITHOUT_DRY_RUN: [[&str; 2]; 8] = [
    ["cache", "purge"],
    ["certificate", "prune"],
    ["certificate", "renew"],
    ["middleware", "delete"],
    ["middleware", "save"],
    ["node", "sync"],
    ["site", "delete"],
    ["site", "upload"],
];

async fn run(o: Opts) -> Result<u8, Failure> {
    let words: Vec<&str> = o.rest.iter().map(String::as_str).collect();
    if o.dry_run && WITHOUT_DRY_RUN.iter().any(|c| words.starts_with(c)) {
        return Err(usage(&format!(
            "{} {} has no --dry-run: nothing was done",
            words[0], words[1]
        )));
    }
    // `config validate` of a local file needs no server only when asked
    // to; otherwise the server's validator is the authority.
    let target = Target::resolve(
        o.url.as_deref(),
        o.token_file.as_deref(),
        o.ca_file.clone(),
        &|k| std::env::var(k).ok(),
    );
    // A mistake in the command is the better answer than a missing token.
    let c = target.and_then(|t| Client::new(&t));
    let c = c.unwrap_or_else(|e| Client::unusable(&e));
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
            let mut req = json!({"source": source, "text": text, "tenant": o.tenant});
            add_acme(&o, &mut req)?;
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
            let plan = planned(&c, "/api/v1/domains/plan", &req).await?;
            let note = format!("domain {}", sanitize(name));
            let code = apply_plan(&c, &o, plan.clone(), note).await?;
            if !o.json && !o.dry_run {
                until_it_opens(&c, &plan).await;
            }
            Ok(code)
        }
        ["domain", "remove", name] => domain::remove(&c, &o, name).await,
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
            if o.json {
                println!("{}", json_line(&json!({"ok": true})));
            } else {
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
        _ => Err(usage(&no_command(&words))),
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

/// The panel's answer to a document that is not valid.
async fn faults(c: &Client, doc: &Value) -> Result<Option<Value>, Failure> {
    let r = c
        .ok(Method::POST, "/api/v1/config/validate", Some(doc))
        .await?;
    Ok((r["valid"].as_bool() != Some(true)).then_some(r))
}

async fn server_validate(c: &Client, doc: &Value) -> Result<Option<String>, Failure> {
    Ok(faults(c, doc).await?.as_ref().map(validation_text))
}

/// What is wrong with a document, or else what the panel warns about, each as
/// `path: message`.
async fn checked(c: &Client, doc: &Value) -> Result<(Option<String>, Vec<String>), Failure> {
    let r = c
        .ok(Method::POST, "/api/v1/config/validate", Some(doc))
        .await?;
    if r["valid"].as_bool() != Some(true) {
        return Ok((Some(validation_text(&r)), Vec::new()));
    }
    let warnings = (r["warnings"].as_array().into_iter().flatten())
        .filter_map(|w| {
            let message = sanitize(w["message"].as_str()?);
            Some(match w["path"].as_str().filter(|p| !p.is_empty()) {
                Some(path) => format!("{}: {message}", sanitize(path)),
                None => message,
            })
        })
        .collect();
    Ok((None, warnings))
}

fn print_warnings(warnings: &[String]) {
    for w in warnings {
        eprintln!("note: {w}");
    }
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
    println!("{}", status_lines(&s).join("\n"));
    Ok(exit::OK)
}

/// What runs, a line each, then what is wrong.
fn status_lines(s: &Value) -> Vec<String> {
    fn all(v: &Value) -> impl Iterator<Item = &Value> {
        v.as_array().into_iter().flatten()
    }
    fn named<'a>(items: impl Iterator<Item = String> + 'a) -> String {
        const SHOWN: usize = 5;
        let mut items: Vec<String> = items.collect();
        let more = items.len().saturating_sub(SHOWN);
        items.truncate(SHOWN);
        if more > 0 {
            items.push(format!("and {more} more"));
        }
        items.join(", ")
    }
    let time = |v: &Value| v.as_i64().map(utc);
    let mut out = Vec::new();
    let mut line = |what: &str, text: String| out.push(format!("{what:<16} {text}"));

    let since = time(&s["applied_at_unix"]).map(|t| format!(" (applied {t})"));
    line(
        "generation",
        plain(&s["generation"]) + &since.unwrap_or_default(),
    );
    let listeners = all(&s["listeners"]);
    let listeners = listeners.map(|l| format!("{} {}", plain(&l["name"]), plain(&l["address"])));
    line("listeners", named(listeners));
    line("routes", plain(&s["routes"]));
    let issued = || all(&s["acme"]).filter(|c| !c["not_after_unix"].is_null());
    let files = s["certificates"].as_u64().unwrap_or(0);
    let mut certificates = (files + issued().count() as u64).to_string();
    if issued().next().is_some() {
        let until =
            |c: &Value| format!("{} until {}", plain(&c["name"]), day(&c["not_after_unix"]));
        let _ = write!(certificates, " ({})", named(issued().map(until)));
    }
    line("certificates", certificates);
    let targets = || all(&s["upstreams"]).flat_map(|u| all(&u["targets"]).map(move |t| (u, t)));
    let health = |t: &Value| match t["health"].as_str() {
        Some(h) => h.to_owned(),
        // (An older gateway.)
        None if t["healthy"] == true => "healthy".into(),
        None => "unhealthy".into(),
    };
    let states = ["healthy", "unchecked", "unhealthy", "failing"].map(|state| {
        let n = targets().filter(|(_, t)| health(t) == state).count();
        (n > 0).then(|| format!("{n} {state}"))
    });
    let states: Vec<String> = states.into_iter().flatten().collect();
    line(
        "targets",
        if states.is_empty() {
            "none".into()
        } else {
            states.join(", ")
        },
    );
    line("connections", plain(&s["open_connections"]));

    let mut problem = |text: String| out.push(format!("{:<16} {text}", "PROBLEM"));
    for (u, t) in targets() {
        let state = health(t);
        if matches!(state.as_str(), "unhealthy" | "failing") {
            let why = t["check_error"]
                .as_str()
                .map(|e| format!(": {}", sanitize(e)));
            problem(format!(
                "target {} of upstream {} is {state}{}",
                plain(&t["address"]),
                plain(&u["id"]),
                why.unwrap_or_default()
            ));
        }
    }
    for c in all(&s["acme"]).filter(|c| c["state"] != "valid") {
        let names = named(all(&c["hosts"]).map(plain));
        let retry = time(&c["next_attempt_unix"]).map(|t| format!(" (tried again {t})"));
        problem(match c["last_error"].as_str() {
            Some(e) => format!(
                "no new certificate for {names}: {}{}",
                sanitize(e),
                retry.unwrap_or_default()
            ),
            None => format!("the certificate for {names} is being asked for"),
        });
    }
    for c in all(&s["certificate_problems"]) {
        problem(format!(
            "the changed files of certificate {} were refused, the one before is served: {}",
            plain(&c["name"]),
            plain(&c["error"])
        ));
    }
    for f in all(&s["folder_problems"]) {
        problem(format!(
            "the folder {} of {} cannot be opened: {}",
            plain(&f["root"]),
            named(all(&f["routes"]).map(plain)),
            plain(&f["error"])
        ));
    }
    if let Some(first) = all(&s["last_rejected"]["errors"]).next() {
        problem(format!(
            "a change was refused{}: {} {}",
            time(&s["last_rejected"]["at_unix"])
                .map(|t| format!(" {t}"))
                .unwrap_or_default(),
            sanitize(first["path"].as_str().unwrap_or_default()),
            plain(&first["message"])
        ));
    }
    if let Some(n) = s["left_out_total"].as_u64().filter(|n| *n > 0) {
        problem(format!(
            "{n} part(s) of the configuration are not served, this build has no module for them (config remove-unavailable)"
        ));
    }
    out
}

fn day(unix: &Value) -> String {
    let text = unix.as_i64().map(utc).unwrap_or_default();
    text.split(' ').next().unwrap_or_default().to_owned()
}

async fn validate(c: &Client, o: &Opts, file: &Path) -> Result<u8, Failure> {
    let doc = read_doc(file)?;
    let (wrong, warnings) = checked(c, &doc).await?;
    let err = wrong.or_else(|| refuse_words(&doc).err());
    if o.json {
        println!(
            "{}",
            json_line(&json!({"valid": err.is_none(), "error": err, "warnings": warnings}))
        );
    } else if let Some(e) = &err {
        eprintln!("{}: invalid: {e}", file.display());
    } else {
        print_warnings(&warnings);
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
    // A broken rule does not matter here. What does not fit the schema does:
    // it can be a secret in the wrong place, which nothing would hide.
    let no_rule = |r: &Value| r["errors"].as_array().is_none_or(Vec::is_empty);
    if let Some(r) = faults(c, &want).await?.filter(no_rule) {
        return Err(Failure(
            exit::INVALID,
            format!("{}: invalid: {}", file.display(), validation_text(&r)),
        ));
    }
    let (version, have) = current(c).await?;
    let found = compare(&have, &want);
    print_changes(o, version, &found);
    Ok(if found.changes.is_empty() {
        exit::OK
    } else {
        exit::DRIFT
    })
}

/// `--agree-tos`, `--email` and `--staging` in a plan's request: automatic
/// certificates, for an installation that does not have them yet.
fn add_acme(o: &Opts, request: &mut Value) -> Result<(), Failure> {
    if o.agree_tos {
        request["acme"] = json!({"agree_to_terms": true, "staging": o.staging,
                                 "email": o.email.as_deref().unwrap_or_default()});
    } else if o.staging || o.email.is_some() {
        return Err(usage(
            "--email and --staging go with --agree-tos (Let's Encrypt's terms of service: https://letsencrypt.org/repository/)",
        ));
    }
    Ok(())
}

/// The `POST /domains/plan` request of `domain add`.
fn domain_request(o: &Opts, name: &str) -> Result<Value, Failure> {
    if o.status_class.is_some() {
        return Err(usage("--status: 301, 302, 307 or 308"));
    }
    let mut r = json!({"domain": name, "https": !o.no_https,
                       "redirect_status": o.status.unwrap_or(308)});
    match o.canonical.as_deref() {
        // The name as given, which the server works out.
        None => {}
        Some(c @ ("www" | "apex" | "none")) => r["canonical"] = json!(c),
        Some(_) => return Err(usage("--canonical: www, apex or none")),
    }
    add_acme(o, &mut r)?;
    if let Some(t) = &o.tenant {
        r["tenant"] = json!(t);
    }
    match (&o.upstream, &o.target, &o.redirect_to) {
        (Some(u), None, None) => r["upstream"] = json!(u),
        (None, Some(t), None) => r["target"] = json!(t),
        (None, None, Some(url)) => r["redirect_to"] = json!(url),
        (None, None, None) => {
            return Err(usage(
                "domain add: say where the domain leads: --target <host:port or folder>, --upstream <id> or --redirect-to <url>",
            ));
        }
        _ => {
            return Err(usage(
                "domain add: a domain leads to one place: one of --target, --upstream and --redirect-to",
            ));
        }
    }
    if let Some(keep) = &o.keep {
        if o.redirect_to.is_none() {
            return Err(usage("--keep goes with --redirect-to"));
        }
        if !["path", "query", "none"].contains(&keep.as_str()) {
            return Err(usage("--keep: path, query or none"));
        }
        r["keep"] = json!(keep);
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
    let php = matches!(kind, "wordpress" | "woocommerce" | "laravel");
    if php && (o.root.is_none() || o.fpm.is_none()) {
        return Err(usage(&format!(
            "app setup {kind} needs the site's folder and PHP-FPM: --root /var/www/site \
             --fpm unix:/run/php/php-fpm.sock (or --fpm host:9000)"
        )));
    }
    if matches!(kind, "spa" | "static") && o.root.is_none() {
        return Err(usage(&format!(
            "app setup {kind} needs the site's folder: --root /var/www/site"
        )));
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
    let mut agree = false;
    for s in review {
        let why = sanitize(s["reason"].as_str().unwrap_or_default());
        agree |= why.contains(TERMS);
        println!(
            "  not converted: {} — {why} ({})",
            sanitize(s["what"].as_str().unwrap_or_default()),
            sanitize(s["at"].as_str().unwrap_or_default())
        );
    }
    if agree {
        println!("  {AGREE}");
    }
}

/// `domain add` and `app setup`: the server plans (validates, diffs);
/// applied with the planned version as base unless `--dry-run`.
async fn plan_and_apply(
    c: &Client,
    o: &Opts,
    path: &str,
    req: &Value,
    default_note: String,
) -> Result<u8, Failure> {
    let plan = planned(c, path, req).await?;
    apply_plan(c, o, plan, default_note).await
}

async fn planned(c: &Client, path: &str, req: &Value) -> Result<Value, Failure> {
    let plan = c.ok(Method::POST, path, Some(req)).await;
    plan.map_err(|e| naming_the_flag(e.into()))
}

/// Says when a new site is served: its certificate takes some seconds, and a
/// browser that comes earlier shows an error. The change is applied whatever
/// happens here; a script does not wait. `plan`: what the panel answered.
async fn until_it_opens(c: &Client, plan: &Value) {
    use crate::domains::{Readiness, in_the_way, readiness, served_line};
    use std::io::IsTerminal;
    let url = plan["url"].as_str().unwrap_or_default();
    let names: Vec<String> = (plan["names"].as_array().into_iter().flatten())
        .filter_map(|n| n.as_str().map(str::to_owned))
        .collect();
    let served = |now: &Readiness| {
        let doubts = in_the_way(plan, now);
        println!("{}", sanitize(&served_line(plan, now, &doubts)));
        if !doubts.is_empty() {
            println!("what may keep visitors away:");
            for doubt in &doubts {
                println!("  {}", sanitize(doubt));
            }
        }
    };
    if !url.starts_with("https:") {
        served(&Readiness::Ready {
            proven: false,
            distrusted: Vec::new(),
        });
        return;
    }
    let mut left = if std::io::stdout().is_terminal() {
        60
    } else {
        0
    };
    let mut said = false;
    loop {
        let certificates = c.ok(Method::GET, "/api/v1/certificates", None).await;
        let now = u64::try_from(crate::store::now()).unwrap_or(0);
        match certificates.map(|v| readiness(&names, &v, now, &plan["document"])) {
            Ok(now @ Readiness::Ready { .. }) => {
                served(&now);
                return;
            }
            Ok(Readiness::Failing { names, why, file }) => {
                let names = sanitize(&names.join(" and "));
                if file {
                    println!(
                        "there is a problem with the certificate for {names}: {}",
                        sanitize(&why)
                    );
                    println!(
                        "it comes from a file, so the gateway does not get another one by \
                         itself: renew or repair the file, or import another certificate"
                    );
                } else {
                    println!("no certificate for {names} yet: {}", sanitize(&why));
                    println!(
                        "every name has to lead to this server, and port 80 has to be open to the \
                         internet; the gateway tries again by itself"
                    );
                }
                return;
            }
            Ok(Readiness::Waiting(_)) if left > 0 => {}
            // Not now, or not for this token to read.
            _ => {
                println!(
                    "{} opens once its certificate is there: \
                     `ployrix-gateway status` says when",
                    sanitize(url)
                );
                return;
            }
        }
        if !said {
            println!("waiting for the certificate (Ctrl-C stops the waiting, not the change)");
            said = true;
        }
        left -= 1;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// What the panel says when an agreement is missing. It answers alike for
/// its forms and for these commands, where it is given with an option.
const TERMS: &str = "agree to Let's Encrypt's terms";
const AGREE: &str = "--agree-tos agrees to them: https://letsencrypt.org/repository/";

fn naming_the_flag(f: Failure) -> Failure {
    if f.1.contains(TERMS) {
        return Failure(f.0, format!("{}\n{AGREE}", f.1));
    }
    f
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
        for w in plan["warnings"].as_array().into_iter().flatten() {
            eprintln!("note: {}", sanitize(w.as_str().unwrap_or_default()));
        }
    }
    // Known before anything is sent: the plan is shown, and not applied.
    if let Some(why) = plan["refused"].as_str() {
        return Err(Failure(
            exit::DENIED,
            format!("this token may not apply it: {}", sanitize(why)),
        ));
    }
    let changes = plan["changes"].as_array().map_or(0, Vec::len);
    let answer = |mut v: Value| {
        // What an import did not convert.
        if let Some(report) = plan.get("report") {
            v["report"] = report.clone();
        }
        println!("{}", json_line(&v));
    };
    if o.dry_run {
        let open = dry_apply(c, &plan["document"], base).await?;
        if o.json {
            let mut v = json!({"ok": true, "dry_run": true, "version": base, "notes": notes,
                               "warnings": plan["warnings"], "changes": plan["changes"]});
            open.put_into(&mut v);
            answer(v);
        } else {
            println!("dry run: {changes} change(s), nothing applied");
            open.print();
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
        answer(json!({"ok": true, "version": r["version"], "notes": notes,
                   "warnings": plan["warnings"],
                   "changes": if unchanged { 0 } else { changes }, "unchanged": unchanged}));
    } else {
        println!("{}", outcome(&r, changes));
    }
    Ok(exit::OK)
}

/// What came of a document that was applied, in words. The server may hold it
/// already, whatever could be compared here.
fn outcome(answer: &Value, changes: usize) -> String {
    let version = plain(&answer["version"]);
    if answer["unchanged"] == true {
        format!("nothing to change: version {version} already holds this")
    } else {
        format!("applied {changes} change(s) as version {version}")
    }
}

/// Refuses a document that has the word for a hidden secret where the secret
/// itself belongs: a header would be sent with that word from then on.
fn refuse_masked(found: &Compared) -> Result<(), Failure> {
    let Some(at) = found.masked.first() else {
        return Ok(());
    };
    let what = if found.unknown.contains(at) {
        "would replace the value in use"
    } else {
        "would be taken for the value itself"
    };
    Err(Failure(
        exit::INVALID,
        format!(
            "{}: \"{}\" {what}. A token that may only read exports it like that: write the value itself, or export again with a token that may change the configuration",
            sanitize(at),
            crate::guard::HIDDEN
        ),
    ))
}

/// Refuses a file that leaves out what leads to the panel, as one does that
/// somebody wrote from scratch: it becomes the whole configuration, and the
/// panel would be gone with it.
fn refuse_without_panel(file: &Path, have: &Value, want: &Value) -> Result<(), Failure> {
    let gone = crate::guard::panel_left_out(have, want);
    if gone.is_empty() {
        return Ok(());
    }
    let file = file.display();
    Err(Failure(
        exit::INVALID,
        format!(
            "{file} leaves out what leads to the panel ({}), and it would become the whole configuration: nobody would reach the panel any more.\n\
             `ployrix-gateway config export --output running.json` writes what runs now: make the change in that file and apply it. With --without-panel {file} is applied as it is",
            sanitize(&gone.join(", "))
        ),
    ))
}

async fn apply(c: &Client, o: &Opts, file: &Path) -> Result<u8, Failure> {
    let want = read_doc(file)?;
    let (wrong, warnings) = checked(c, &want).await?;
    if let Some(e) = wrong {
        return Err(Failure(
            exit::INVALID,
            format!("{}: invalid: {e}", file.display()),
        ));
    }
    let (running, have) = current(c).await?;
    let base = o.base.or(running);
    still_runs(o, running)?;
    let found = compare(&have, &want);
    refuse_masked(&found)?;
    if !o.without_panel {
        refuse_without_panel(file, &have, &want)?;
    }
    refuse_words(&want).map_err(|e| Failure(exit::INVALID, format!("{}: {e}", file.display())))?;
    if o.dry_run {
        let open = match found.is_same() {
            true => Open::default(),
            false => dry_run(c, &want, base).await?.with(warnings),
        };
        print_dry_run(o, running, &found, &open);
        return Ok(exit::OK);
    }
    if found.is_same() {
        print_changes(o, running, &found);
        if !o.json {
            println!("nothing to apply");
        }
        return Ok(exit::OK);
    }
    if !o.json {
        print_warnings(&warnings);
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
    let unchanged = r["unchanged"] == true;
    let changes = found.changes.len();
    if o.json {
        println!(
            "{}",
            json_line(&json!({"ok": true, "version": r["version"],
                              "changes": if unchanged { 0 } else { changes }, "unchanged": unchanged,
                              "warnings": warnings}))
        );
    } else {
        println!("{}", outcome(&r, changes));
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
        Some(p) => {
            write_new(p, text.as_bytes())?;
            if o.json {
                println!("{}", json_line(&json!({"ok": true})));
            }
        }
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
    // The list is for whoever may not remove them too; a dry run passes only
    // where the removal would.
    let refused = &listed["refused"];
    let why = sanitize(refused["error"].as_str().unwrap_or(""));
    let open = Open::of(&listed);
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
        if o.dry_run && refused.is_object() {
            let status = refused["status"].as_u64().and_then(|s| s.try_into().ok());
            return Err(Failure::from(ClientError::Api {
                status: status.unwrap_or(403),
                message: why,
            }));
        }
        if o.json {
            let mut v = json!({"ok": true, "version": listed["version"], "removed": parts, "routes_answering_503": listed["routes_answering_503"]});
            open.put_into(&mut v);
            if refused.is_object() {
                v["refused"] = json!(why);
            }
            println!("{}", json_line(&v));
        } else if o.dry_run {
            open.print();
            println!("dry run: nothing removed");
        } else if refused.is_object() {
            println!("removing them would be refused: {why}");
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
            json_line(
                &json!({"ok": true, "applied": true, "version": r["version"], "removed": r["removed"], "routes_answering_503": r["routes_answering_503"]})
            )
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

/// Refuses a change that is meant for another version (`--base`) than the one
/// that runs.
fn still_runs(o: &Opts, running: Option<i64>) -> Result<(), Failure> {
    let Some(base) = o.base.filter(|base| Some(*base) != running) else {
        return Ok(());
    };
    let running = running.map_or("none".into(), |v| v.to_string());
    Err(Failure(
        exit::CONFLICT,
        format!(
            "the running configuration is version {running}, not {base}; diff again before applying"
        ),
    ))
}

async fn rollback(c: &Client, o: &Opts, version: i64) -> Result<u8, Failure> {
    let (running, have) = current(c).await?;
    still_runs(o, running)?;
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
    let found = compare_versions(&have, &want);
    if o.dry_run {
        let mut open = Open::default();
        if !found.is_same() {
            open = dry_run(c, &want, running).await?;
            if open.has(PERMISSIONS) {
                // The panel validates only what it may be asked to apply.
                if let Some(e) = validate_as_shown(c, &want).await? {
                    return Err(Failure(exit::INVALID, format!("version {version}: {e}")));
                }
            } else if !found.unknown.is_empty() {
                // It was asked about the paths in use, not the version's.
                open.checks.push(SECRET_PATHS.into());
            }
        }
        print_dry_run(o, running, &found, &open);
        return Ok(exit::OK);
    }
    if !o.yes {
        if o.json {
            let mut v = changes_json(running, &found);
            Open::all().put_into(&mut v);
            println!("{}", json_line(&v));
            return Ok(exit::OK);
        }
        print_changes(o, running, &found);
        println!("add --yes to roll back to version {version}");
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
        // `action` is tagged by `type` (forward, redirect, static, php, …).
        let (action, away) = (&r["action"], crate::topology::away(r));
        let kind = action["type"].as_str().unwrap_or("");
        let action = match (away, action["upstream"].as_str(), action["to"].as_str()) {
            // It answers every request before the action runs.
            (Some((to, status)), ..) => format!("redirect {status} → {to}"),
            (None, Some(u), _) => format!("{kind} → {u}"),
            (None, None, Some(to)) => {
                let status = action["status"].as_u64().unwrap_or(302);
                format!("{kind} {status} → {to}")
            }
            (None, None, None) => kind.to_owned(),
        };
        println!(
            "{:<24} {:<36} {:<16} {}",
            sanitize(r["id"].as_str().unwrap_or("")),
            sanitize(&hosts),
            crate::topology::shown_path(r),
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
        if l["protocol"] == "udp" {
            println!("  {name}: UDP listener (one route for every datagram)");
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
            "site uploads are off; on the server: sudo ployrix-gateway-installer site-uploads --on (or start the panel with --sites-dir <folder>)".into(),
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
    let there = |doc: &Value| -> Option<Value> {
        let mut routes = doc["routes"].as_array()?.iter();
        routes.find(|r| r["id"] == route).cloned()
    };
    if there(&want).is_none() {
        return Err(Failure(
            exit::ERROR,
            format!("no route {}", sanitize(route)),
        ));
    }
    let along = crate::sites::serve_release(&mut want, route, &root)
        .map_err(|e| Failure(exit::INVALID, e))?;
    let away = there(&want)
        .as_ref()
        .and_then(crate::topology::away)
        .map(|(to, _)| sanitize(to));
    let said_more = || {
        for line in along.said(&want, route) {
            println!("{line}");
        }
    };
    let (wrong, warnings) = checked(c, &want).await?;
    // (A dry run says them with what it found.)
    if !o.json && !o.dry_run {
        print_warnings(&warnings);
    }
    if let Some(e) = wrong {
        return Err(Failure(
            exit::INVALID,
            format!("route {}: {e}", sanitize(route)),
        ));
    }
    let found = compare(&have, &want);
    if found.changes.is_empty() {
        if o.json {
            print_dry_run(o, running, &found, &Open::default());
        } else {
            print_changes(o, running, &found);
            println!("already served");
            said_more();
        }
        return Ok(exit::OK);
    }
    if o.dry_run {
        let open = dry_apply(c, &want, running).await?.with(warnings);
        if !o.json {
            said_more();
        }
        print_dry_run(o, running, &found, &open);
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
        let mut v = json!({"ok": true, "version": r["version"], "root": root,
                           "taken_off": along.taken_off, "also": along.routes, "warnings": warnings});
        if let Some(to) = &away {
            v["redirects_to"] = json!(to);
        }
        println!("{}", json_line(&v));
    } else {
        println!(
            "route {} serves {} {} (version {})",
            sanitize(route),
            sanitize(site),
            sanitize(release),
            plain(&r["version"])
        );
        said_more();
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
             (after `purge`, --url names a page: put the panel's --url before `purge`, or set PLOYRIX_GATEWAY_URL)",
        ));
    }
    if !o.urls.is_empty() && o.host.is_none() {
        return Err(usage(
            "cache purge: --url is a page of one site: add --host <name>",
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
pub(crate) fn utc(t: i64) -> String {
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
        Some("compose") => println!("{}", sanitize_lines(v["compose"].as_str().unwrap_or(""))),
        Some("docker-run") => {
            println!("{}", sanitize_lines(v["docker_run"].as_str().unwrap_or("")));
        }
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

/// What [`compare`] found.
#[derive(Debug, Default, PartialEq)]
pub struct Compared {
    pub changes: Vec<Change>,
    /// Secrets that a document has only as readers see them: whether they
    /// are the same is not known.
    pub unknown: Vec<String>,
    /// Those that `new` hides and `old` does not, or does not have at all:
    /// applied, the word that stands for a secret would become the secret.
    pub masked: Vec<String>,
    /// Both are versions of the history.
    versions: bool,
}

impl Compared {
    /// Whether nothing is to be done to get from one to the other.
    pub fn is_same(&self) -> bool {
        self.changes.is_empty() && self.unknown.is_empty()
    }
}

/// Structural difference from `old` to `new`. Arrays of objects that all
/// carry a string `id` are matched by id (so reordering routes is one
/// change, not many); other arrays by position. The values are compared as
/// they are and shown as the panel shows them to readers: a secret that was
/// replaced is a change whose two sides look the same.
pub fn diff(old: &Value, new: &Value) -> Vec<Change> {
    compare(old, new).changes
}

/// [`diff`], and what could not be compared.
pub fn compare(old: &Value, new: &Value) -> Compared {
    between(old, new, Compared::default())
}

/// [`compare`] for two versions of the history. Who is no owner reads one
/// word for the path of any secret file: in a file that is applied it keeps
/// the path in use, but in two versions it may stand for two paths.
fn compare_versions(old: &Value, new: &Value) -> Compared {
    let out = Compared {
        versions: true,
        ..Compared::default()
    };
    between(old, new, out)
}

fn between(old: &Value, new: &Value, mut out: Compared) -> Compared {
    let shown = |mut d: Value| {
        crate::guard::redact(&mut d);
        hide_in_addresses(&mut d);
        d
    };
    let (old_shown, new_shown) = (shown(old.clone()), shown(new.clone()));
    let (old_other, new_other) = (shown(other_texts(old)), shown(other_texts(new)));
    let old = Part {
        real: old,
        shown: &old_shown,
        other: &old_other,
    };
    let new = Part {
        real: new,
        shown: &new_shown,
        other: &new_other,
    };
    walk("", old, new, &mut out);
    out
}

/// The document with another text for each: where a secret is hidden, both
/// are shown as the same. (An address of a list is shown without its query.)
fn other_texts(v: &Value) -> Value {
    match v {
        Value::String(s) => match s.strip_suffix('…') {
            Some(s) => json!(format!("{s}x")),
            None => json!("x"),
        },
        Value::Array(a) => a.iter().map(other_texts).collect(),
        Value::Object(o) => (o.iter())
            .map(|(k, v)| (k.clone(), other_texts(v)))
            .collect(),
        v => v.clone(),
    }
}

/// No document with a password in an address is valid, but the differences of
/// one are shown before anything looks at that.
fn hide_in_addresses(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let std::borrow::Cow::Owned(hidden) = ployrix_gateway_config::hide_passwords(s) {
                *s = hidden;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(hide_in_addresses),
        Value::Object(o) => o.values_mut().for_each(hide_in_addresses),
        _ => {}
    }
}

/// A value of a document, what of it may be shown, and what would be if its
/// texts were others.
#[derive(Clone, Copy)]
struct Part<'a> {
    real: &'a Value,
    shown: &'a Value,
    other: &'a Value,
}

impl<'a> Part<'a> {
    fn get(self, at: impl serde_json::value::Index + Copy) -> Option<Self> {
        Some(Self {
            real: self.real.get(at)?,
            shown: self.shown.get(at)?,
            other: self.other.get(at)?,
        })
    }

    /// Whether this is what readers get in place of a secret. The same text
    /// elsewhere is a text like any other, and so is the word for the path
    /// of a secret file: written back, the server takes it for that path.
    fn is_hidden(self) -> bool {
        self.shown.is_string() && self.real == self.shown && self.other == self.shown
    }

    /// Adds the places below `path` where this has such a word.
    fn find_hidden(self, path: &str, out: &mut Vec<String>) {
        if self.is_hidden() {
            out.push(path.to_owned());
        }
        let mut below = |path: String, part: Option<Self>| {
            if let Some(part) = part {
                part.find_hidden(&path, out);
            }
        };
        match self.shown {
            Value::Object(o) => {
                for k in o.keys() {
                    below(format!("{path}/{}", escape(k)), self.get(k.as_str()));
                }
            }
            Value::Array(a) => {
                let ids = ids(a);
                for i in 0..a.len() {
                    let path = match &ids {
                        Some(ids) => format!("{path}[id={}]", escape(ids[i])),
                        None => format!("{path}/{i}"),
                    };
                    below(path, self.get(i));
                }
            }
            _ => {}
        }
    }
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

fn walk(path: &str, old: Part<'_>, new: Part<'_>, out: &mut Compared) {
    let added = |path: String, part: Part<'_>, out: &mut Compared| {
        part.find_hidden(&path, &mut out.masked);
        out.changes.push(Change {
            path,
            op: "added",
            old: None,
            new: Some(part.shown.clone()),
        });
    };
    let removed = |path: String, part: Part<'_>| Change {
        path,
        op: "removed",
        old: Some(part.shown.clone()),
        new: None,
    };
    // (What is shown has the shape of what is there, down to the secrets.)
    match (old.shown, new.shown) {
        (Value::Object(a), Value::Object(b)) => {
            for k in a.keys() {
                let p = format!("{path}/{}", escape(k));
                match (old.get(k.as_str()), new.get(k.as_str())) {
                    (Some(x), Some(y)) => walk(&p, x, y, out),
                    (Some(x), None) => out.changes.push(removed(p, x)),
                    (None, _) => {}
                }
            }
            for k in b.keys().filter(|k| !a.contains_key(*k)) {
                if let Some(y) = new.get(k.as_str()) {
                    added(format!("{path}/{}", escape(k)), y, out);
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => match (ids(a), ids(b)) {
            (Some(ia), Some(ib)) => {
                for (i, id) in ia.iter().enumerate() {
                    let p = format!("{path}[id={}]", escape(id));
                    let there = ib.iter().position(|x| x == id);
                    match (old.get(i), there.and_then(|j| new.get(j))) {
                        (Some(x), Some(y)) => walk(&p, x, y, out),
                        (Some(x), None) => out.changes.push(removed(p, x)),
                        (None, _) => {}
                    }
                }
                for (j, id) in ib.iter().enumerate() {
                    if !ia.contains(id)
                        && let Some(y) = new.get(j)
                    {
                        added(format!("{path}[id={}]", escape(id)), y, out);
                    }
                }
                let order_a: Vec<&&str> = ia.iter().filter(|x| ib.contains(x)).collect();
                let order_b: Vec<&&str> = ib.iter().filter(|x| ia.contains(x)).collect();
                if order_a != order_b {
                    out.changes.push(Change {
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
                    match (old.get(i), new.get(i)) {
                        (Some(x), Some(y)) => walk(&p, x, y, out),
                        (Some(x), None) => out.changes.push(removed(p, x)),
                        (None, Some(y)) => added(p, y, out),
                        (None, None) => {}
                    }
                }
            }
        },
        _ => {
            let below = path;
            // What a reader who is no owner gets for the path of a secret file:
            // written back, the server takes it for the path that is stored.
            let key = below.rsplit('/').next().unwrap_or_default();
            let stands_for = |word: Part<'_>, kept: Part<'_>| {
                let kept = kept.real.as_str().filter(|_| word.real != kept.real);
                let as_read = kept.and_then(|kept| crate::guard::hidden(key, kept));
                as_read.is_some_and(|as_read| *word.real == as_read)
            };
            let same = old.real.as_str().filter(|_| old.real == new.real);
            let may_be_two = |word| crate::guard::hidden(key, word).as_deref() == Some(word);
            let path = if path.is_empty() { "/" } else { path };
            if stands_for(old, new) || out.versions && same.is_some_and(may_be_two) {
                out.unknown.push(path.into());
            } else if old.shown == new.shown && (old.is_hidden() || new.is_hidden()) {
                if !old.is_hidden() {
                    out.masked.push(path.into());
                }
                out.unknown.push(path.into());
            } else if old.real != new.real && !stands_for(new, old) {
                new.find_hidden(below, &mut out.masked);
                out.changes.push(Change {
                    path: path.into(),
                    op: "changed",
                    old: Some(old.shown.clone()),
                    new: Some(new.shown.clone()),
                });
            }
        }
    }
}

/// The differences as they are answered with `--json`.
fn changes_json(version: Option<i64>, found: &Compared) -> Value {
    let changes = &found.changes;
    let mut v =
        json!({"running_version": version, "changes": changes, "drift": !changes.is_empty()});
    if !found.unknown.is_empty() {
        v["not_compared"] = json!(found.unknown);
    }
    v
}

/// The differences a dry run found, and what it leaves open.
fn print_dry_run(o: &Opts, version: Option<i64>, found: &Compared, open: &Open) {
    if o.json {
        let mut v = changes_json(version, found);
        open.put_into(&mut v);
        println!("{}", json_line(&v));
        return;
    }
    print_changes(o, version, found);
    if found.is_same() {
        println!("nothing to apply");
        return;
    }
    println!("dry run: nothing applied");
    open.print();
}

fn print_changes(o: &Opts, version: Option<i64>, found: &Compared) {
    let changes = &found.changes;
    if o.json {
        println!("{}", json_line(&changes_json(version, found)));
        return;
    }
    for at in &found.unknown {
        println!(
            "? {}: not compared, one side has {} in place of the value",
            sanitize(at),
            crate::guard::HIDDEN
        );
    }
    if changes.is_empty() {
        println!(
            "{}",
            if found.unknown.is_empty() {
                "no differences"
            } else {
                "no other differences"
            }
        );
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
        let at = sanitize(&c.path);
        match c.op {
            "added" => println!("+ {at} = {}", short(&c.new)),
            "removed" => println!("- {at} (was {})", short(&c.old)),
            _ if c.old == c.new => println!("~ {at}: another value (a secret, not shown)"),
            _ => println!("~ {at}: {} → {}", short(&c.old), short(&c.new)),
        }
    }
    println!("{} difference(s)", changes.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_what_runs_and_what_is_wrong() {
        let mut s = json!({
            "generation": 2, "applied_at_unix": 1_798_161_853, "routes": 3, "certificates": 1,
            "open_connections": 4, "last_rejected": null,
            "listeners": [{"name": "web", "address": "0.0.0.0:80"},
                          {"name": "websecure", "address": "0.0.0.0:443"}],
            "acme": [{"name": "shop", "hosts": ["shop.example"], "state": "valid",
                      "not_after_unix": 1_805_937_853}],
            "upstreams": [{"id": "app", "targets": [
                {"address": "10.0.0.1:80", "healthy": true, "health": "healthy"},
                {"address": "10.0.0.2:80", "healthy": true, "health": "unchecked"}]}],
        });
        let lines = status_lines(&s).join("\n");
        for line in [
            "generation       2 (applied 2026-12-25",
            "listeners        web 0.0.0.0:80, websecure 0.0.0.0:443",
            // From files and from Let's Encrypt.
            "certificates     2 (shop until 2027-03-25)",
            "targets          1 healthy, 1 unchecked",
            "connections      4",
        ] {
            assert!(lines.contains(line), "{line}: {lines}");
        }
        assert!(!lines.contains("PROBLEM"), "{lines}");

        s["upstreams"][0]["targets"][0] = json!({"address": "10.0.0.1:80", "healthy": false,
            "health": "unhealthy", "check_error": "connection\u{1b}[31m refused"});
        s["acme"] = json!([{"name": "a", "hosts": ["a.example"], "state": "failing",
                            "last_error": "no DNS", "next_attempt_unix": 1_798_161_853},
                           {"name": "b", "hosts": ["b.example"], "state": "pending"}]);
        s["certificate_problems"] = json!([{"name": "own", "error": "no key", "at_unix": 1}]);
        s["folder_problems"] = json!([{"root": "/srv/www", "routes": ["domain-a", "blog"],
                                       "error": "No such file or directory (os error 2)"}]);
        s["last_rejected"] = json!({"at_unix": 1_798_161_853, "revision": null, "errors": [
            {"path": "routes[0]", "message": "no host"}]});
        s["left_out_total"] = json!(2);
        let lines = status_lines(&s);
        let problems: Vec<_> = lines.iter().filter(|l| l.starts_with("PROBLEM")).collect();
        assert_eq!(problems.len(), 7, "{lines:#?}");
        for (at, says) in [
            (
                0,
                "target 10.0.0.1:80 of upstream app is unhealthy: connection",
            ),
            (
                1,
                "no new certificate for a.example: no DNS (tried again 2026-12-25",
            ),
            (2, "the certificate for b.example is being asked for"),
            (3, "certificate own were refused"),
            (
                4,
                "folder /srv/www of domain-a, blog cannot be opened: No such file",
            ),
            (5, "routes[0] no host"),
            (6, "2 part(s)"),
        ] {
            assert!(problems[at].contains(says), "{says}: {}", problems[at]);
        }
        assert!(lines.iter().all(|l| !l.contains('\u{1b}')));
        // An answer without any of it is no reason to fail.
        assert!(!status_lines(&json!({})).is_empty());
    }

    #[test]
    fn help_is_about_the_command_that_was_given() {
        let add = help(&["domain", "add", "shop.example"]);
        assert!(add.contains("\n  domain add <name>"), "{add}");
        assert!(
            add.contains("--agree-tos accepts"),
            "all of its lines: {add}"
        );
        assert!(add.contains("--token-file"), "the options: {add}");
        assert!(!add.contains("route list"), "nothing else: {add}");
        assert!(add.lines().count() < 45, "{}", add.lines().count());
        // One that is not there shows its neighbours.
        for given in [
            &["certificate"][..],
            &["certificate", "lst"],
            &["certificate", "--help"],
        ] {
            let all = help(given);
            for one in ["list", "import <name>", "renew <name>", "prune"] {
                assert!(all.contains(&format!("\n  certificate {one}")), "{all}");
            }
            assert!(!all.contains("site upload"), "{all}");
        }
        assert_eq!(help(&["sttus"]), USAGE);
        assert_eq!(help(&[]), USAGE);
        // Every command has its part, those of the other programs too.
        // (`upgrade` is another word for `update`.)
        let named = |c: &&str| !matches!(*c, "commands" | "upgrade");
        for c in ployrix_gateway::subcommand::commands().filter(named) {
            assert_ne!(help(&[c]), USAGE, "{c}");
        }
        let node = help(&["node", "invite", "edge-1"]);
        assert!(node.contains("invite <name>"), "{node}");
    }

    #[test]
    fn an_error_shows_how_the_command_goes_and_no_more() {
        let add = how_it_goes(&["domain", "add", "shop.example"]);
        assert!(add.starts_with("  domain add <name> (--target"), "{add}");
        assert!(add.contains("--help"), "{add}");
        assert!(!add.contains("--token-file"), "{add}");
        assert!(add.lines().count() < 20, "{}", add.lines().count());
        // Not all of them for one that is not there.
        for (words, said) in [
            (
                &["domain", "add"] as &[&str],
                "`domain add` lacks something",
            ),
            (
                &["config", "apply", "a", "b"],
                "`config apply` lacks something",
            ),
            (&["domain", "ad", "x"], "there is no `domain ad`"),
            (&["domain"], "`domain` alone does nothing"),
            (&["sttus"], "there is no such command"),
            (&["sttus", "x"], "there is no such command"),
            (&[], "there is no such command"),
            (
                &["domain", "https://me:pw@shop.example"],
                "there is no `domain https://***@shop.example`",
            ),
        ] {
            assert!(no_command(words).starts_with(said), "{words:?}");
        }
        assert_eq!(how_it_goes(&["sttus"]).lines().count(), 1);
        assert!(how_it_goes(&["sttus"]).contains("ployrix-gateway commands"));
    }

    #[test]
    fn a_missing_agreement_names_its_option() {
        let why = "agree to Let's Encrypt's terms of service to get one";
        let f = naming_the_flag(Failure(exit::INVALID, why.into()));
        assert_eq!(f.0, exit::INVALID);
        assert!(
            f.1.starts_with(why) && f.1.contains("--agree-tos"),
            "{}",
            f.1
        );
        let other = naming_the_flag(Failure(exit::ERROR, "no route".into()));
        assert_eq!(other.1, "no route");
    }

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
        // What is missing is named by its option.
        let bare = args(&["--fpm-root", "/app"]).unwrap();
        for (kind, needs) in [
            ("wordpress", &["--root", "--fpm unix:/"][..]),
            ("laravel", &["--root", "--fpm unix:/"]),
            ("spa", &["--root"]),
            ("static", &["--root"]),
        ] {
            let Err(e) = app_request(&bare, "site", kind) else {
                panic!("{kind} without its folder");
            };
            assert_eq!(e.0, exit::USAGE);
            for n in needs {
                assert!(e.1.contains(n), "{kind}: {}", e.1);
            }
        }
    }

    #[test]
    fn domain_add_builds_the_plan_request() {
        let args = |v: &[&str]| parse(&v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        let o = args(&["domain", "add", "example.com", "--upstream", "app"]).unwrap();
        assert_eq!(
            domain_request(&o, "example.com").unwrap(),
            json!({"domain": "example.com", "https": true, "redirect_status": 308,
                   "upstream": "app"}),
            "which name is canonical is the server's to work out"
        );
        // The first domain also turns automatic certificates on.
        let o = args(&[
            "--target",
            "3000",
            "--agree-tos",
            "--email",
            "me@example.com",
        ])
        .unwrap();
        assert_eq!(
            domain_request(&o, "example.com").unwrap()["acme"],
            json!({"agree_to_terms": true, "email": "me@example.com", "staging": false})
        );
        let o = args(&["--target", "3000", "--staging"]).unwrap();
        let Err(Failure(_, why)) = domain_request(&o, "example.com") else {
            panic!("terms nobody agreed to");
        };
        assert!(why.contains("--agree-tos"), "{why}");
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
        for two in [
            ["--upstream", "a", "--target", "b:1"],
            ["--redirect-to", "https://b.example", "--target", "b:1"],
        ] {
            let Err(Failure(_, why)) = domain_request(&args(&two).unwrap(), "x") else {
                panic!("{two:?}");
            };
            assert!(why.contains("one place"), "{why}");
        }
        // A domain that only leads to another address.
        let to = ["--redirect-to", "https://new.example/", "--status", "301"];
        assert_eq!(
            domain_request(&args(&to).unwrap(), "old.example").unwrap(),
            json!({"domain": "old.example", "https": true, "redirect_status": 301,
                   "redirect_to": "https://new.example/"})
        );
        for (keep, fits) in [
            ("path", true),
            ("query", true),
            ("none", true),
            ("all", false),
        ] {
            let to = [&to[..], &["--keep", keep]].concat();
            let r = domain_request(&args(&to).unwrap(), "old.example");
            assert_eq!(r.is_ok_and(|r| r["keep"] == keep), fits, "{keep}");
        }
        let o = args(&["--target", "3000", "--keep", "query"]).unwrap();
        assert!(domain_request(&o, "x").is_err());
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

    /// Another password, header value or key of a list is a change, though
    /// what it was and is stays hidden.
    #[test]
    fn a_replaced_secret_is_a_change_that_shows_nothing() {
        let route = |mw: Value| json!({"routes": [{"id": "r", "middlewares": mw}]});
        let list = |key: &str| json!({"blocklist": {"sources": [format!("https://lists.test/a?key={key}")]}});
        for (a, b, at) in [
            (
                json!({"auth": {"hash": "$argon2id$old"}}),
                json!({"auth": {"hash": "$argon2id$new"}}),
                "/auth/hash",
            ),
            (
                route(json!({"basic_auth": [{"username": "u", "hash": "$argon2id$old"}]})),
                route(json!({"basic_auth": [{"username": "u", "hash": "$argon2id$new"}]})),
                "/routes[id=r]/middlewares/basic_auth/0/hash",
            ),
            (
                route(json!({"request_headers": {"authorization": "Bearer old", "x": "1"}})),
                route(json!({"request_headers": {"authorization": "Bearer new", "x": "1"}})),
                "/routes[id=r]/middlewares/request_headers/authorization",
            ),
            (list("old"), list("new"), "/blocklist/sources/0"),
        ] {
            let found = compare(&a, &b);
            let paths: Vec<&str> = found.changes.iter().map(|c| c.path.as_str()).collect();
            assert_eq!(paths, [at]);
            assert_eq!(found.changes[0].op, "changed");
            assert!(found.unknown.is_empty() && !found.is_same());
            for shown in [&a, &b].into_iter().zip([&b, &json!({})]) {
                let text = serde_json::to_string(&diff(shown.0, shown.1)).unwrap();
                for secret in ["argon2id", "Bearer", "key="] {
                    assert!(!text.contains(secret), "{text}");
                }
            }
            assert!(compare(&a, &a).is_same());

            // A token that may only read gets the document without them.
            let mut read = a.clone();
            crate::guard::redact(&mut read);
            let found = compare(&read, &b);
            assert!(found.changes.is_empty(), "{:?}", found.changes);
            assert!(
                found.unknown.contains(&at.to_owned()),
                "{:?}",
                found.unknown
            );
            assert!(found.masked.is_empty() && !found.is_same());
            // Written back, it would take the secrets away.
            assert!(compare(&b, &read).masked.contains(&at.to_owned()));
            // Nothing is known of two such copies either.
            assert!(!compare(&read, &read).is_same());
        }
    }

    /// The word for a secret is refused also where nothing is replaced: on a
    /// route that is added, or that has another id by now.
    #[test]
    fn a_hidden_secret_is_not_applied_as_a_new_one() {
        let hidden = crate::guard::HIDDEN;
        let with = |mw: Value| {
            json!({"routes": [
                {"id": "a", "hosts": ["a.test"]},
                {"id": "r", "hosts": ["r.test"], "middlewares": mw}]})
        };
        let header = || json!({"request_headers": {"authorization": hidden, "x": "1"}});
        let user = || json!({"basic_auth": [{"username": "u", "hash": hidden}]});
        let there = json!({"routes": [{"id": "a", "hosts": ["a.test"]}]});
        let at = "/routes[id=r]/middlewares";
        for (have, want, at) in [
            // The route is new here.
            (
                &there,
                with(header()),
                format!("{at}/request_headers/authorization"),
            ),
            (&there, with(user()), format!("{at}/basic_auth/0/hash")),
            (
                &Value::Null,
                with(header()),
                format!("{at}/request_headers/authorization"),
            ),
            // It is there without that, or with something of another kind.
            (
                &with(json!({"compress": true})),
                with(header()),
                format!("{at}/request_headers/authorization"),
            ),
            (
                &with(Value::Null),
                with(user()),
                format!("{at}/basic_auth/0/hash"),
            ),
            (
                &with(json!({"request_headers": {"x": "1"}})),
                with(header()),
                format!("{at}/request_headers/authorization"),
            ),
            (
                &with(json!({"basic_auth": []})),
                with(user()),
                format!("{at}/basic_auth/0/hash"),
            ),
        ] {
            let found = compare(have, &want);
            let Failure(code, why) = refuse_masked(&found).expect_err(&at);
            assert_eq!(code, exit::INVALID);
            assert!(why.starts_with(&at) && why.contains(hidden), "{why}");
            // Nothing is in use there that it would replace.
            assert!(!why.contains("in use"), "{why}");
            // It is a change all the same, and is shown as one.
            assert!(!found.changes.is_empty() && found.unknown.is_empty());
        }
        // With the values themselves it is applied, and so is one that only
        // leaves a secret out.
        let real = with(json!({"request_headers": {"authorization": "Bearer x"},
                               "basic_auth": [{"username": "u", "hash": "$argon2id$x"}]}));
        assert!(refuse_masked(&compare(&there, &real)).is_ok());
        assert!(refuse_masked(&compare(&real, &there)).is_ok());
        // One that is replaced says so.
        let Failure(_, why) = refuse_masked(&compare(&real, &with(header()))).unwrap_err();
        assert!(why.contains("would replace the value in use"), "{why}");
        // Elsewhere the word is a text like any other.
        let mut text = there.clone();
        text["routes"][0]["description"] = json!(hidden);
        text["routes"][0]["middlewares"] = json!({"response_headers": {"x-key": hidden}});
        assert!(refuse_masked(&compare(&there, &text)).is_ok());
    }

    /// A token that is no owner's reads the word for the paths of secret
    /// files, and what it writes back keeps them: they are no difference.
    #[test]
    fn hidden_paths_of_files_are_the_same_on_both_sides() {
        let mut read = json!({
            "acme": {"dns_provider": {"api_token_file": "/etc/gateway/dns-token"}},
            "ai": {"providers": [{"id": "p", "api_key_file": "/etc/gateway/ai-key",
                                  "base_url": "https://ai.test/v1/key"}]},
        });
        let real = read.clone();
        crate::guard::hide_secret_paths(&mut read);
        let hidden = crate::guard::HIDDEN;
        assert_eq!(read["acme"]["dns_provider"]["api_token_file"], hidden);
        let found = compare(&read, &read);
        assert!(found.is_same() && found.masked.is_empty(), "{found:?}");
        // Of an owner's document, which has the paths, it stands for those.
        let kept = compare(&real, &read);
        assert!(kept.is_same() && kept.masked.is_empty(), "{kept:?}");
        // In two versions the word may stand for two paths.
        let versions = compare_versions(&read, &read);
        assert!(versions.changes.is_empty() && versions.masked.is_empty());
        assert!(compare_versions(&real, &real).is_same());
        // Against the word, a path is not known to be the same or another.
        let found = compare(&read, &real);
        assert_eq!(versions.unknown, found.unknown);
        assert!(found.changes.is_empty() && found.masked.is_empty());
        assert_eq!(
            found.unknown,
            [
                "/acme/dns_provider/api_token_file",
                "/ai/providers[id=p]/api_key_file",
                "/ai/providers[id=p]/base_url"
            ]
        );
        // What is another path is another path, and so is another address.
        let provider = |key: &str, text: &str| {
            let mut d = read.clone();
            d["ai"]["providers"][0][key] = json!(text);
            d
        };
        let mut other = real.clone();
        other["acme"]["dns_provider"]["api_token_file"] = json!("/etc/gateway/other");
        for (have, want, at) in [
            (&real, &other, "/acme/dns_provider/api_token_file"),
            (
                &real,
                &provider("base_url", "https://other.test/(redacted)"),
                "/ai/providers[id=p]/base_url",
            ),
            (
                &provider("base_url", "https://other.test/(redacted)"),
                &provider("base_url", "https://ai.test/v1/key"),
                "/ai/providers[id=p]/base_url",
            ),
            // Nothing is there that it could stand for.
            (
                &provider("api_key_file", ""),
                &read,
                "/ai/providers[id=p]/api_key_file",
            ),
        ] {
            let found = compare(have, want);
            let changed: Vec<&str> = found.changes.iter().map(|c| c.path.as_str()).collect();
            assert_eq!(changed, [at], "{found:?}");
            assert!(found.unknown.is_empty() && found.masked.is_empty());
        }
    }

    /// Texts that happen to look like the marks for what is hidden are
    /// compared: nothing is hidden where they are.
    #[test]
    fn a_text_that_looks_like_a_mark_is_compared() {
        let hidden = crate::guard::HIDDEN;
        let of = |text: &str| {
            json!({
                "routes": [{"id": "r", "description": text,
                            "action": {"type": "respond", "body": text},
                            "middlewares": {"response_headers": {"x-text": text}}}],
                "blocklist": {"sources": [format!("/srv/lists/{}", text.replace('/', "_"))]},
            })
        };
        for text in [hidden, "Really?…", "https://lists.test/a?…"] {
            let same = compare(&of(text), &of(text));
            assert!(same.is_same(), "{text}: {same:?}");
            for found in [
                compare(&of(text), &of("other")),
                compare(&of("other"), &of(text)),
            ] {
                assert_eq!(found.changes.len(), 4, "{text}: {found:?}");
                assert!(found.unknown.is_empty() && found.masked.is_empty());
            }
        }
        // The address of a list without its query is one of those.
        let list = json!({"blocklist": {"sources": ["https://lists.test/a?…"]}});
        assert_eq!(compare(&list, &list).unknown, ["/blocklist/sources/0"]);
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
    fn an_option_is_no_value_of_another() {
        for option in ["--note", "--output", "--base"] {
            let e = parse(&s(&["config", "apply", "g.json", option, "--dry-run"])).unwrap_err();
            assert!(e.contains(&format!("{option} needs a value")), "{e}");
        }
    }

    #[test]
    fn tokens_are_never_taken_as_arguments() {
        for given in [
            &["--token", "s3cret"][..],
            &["--token=s3cret"],
            &["-token", "s3cret"],
            &["-token=s3cret"],
        ] {
            let e = parse(&s(&[&["status"], given].concat())).unwrap_err();
            assert!(e.contains("--token-file"), "{e}");
            assert!(!e.contains("s3cret"), "{e}");
        }
    }

    /// What is wrong is said without the value: it goes to the logs of a
    /// pipeline.
    #[test]
    fn an_option_with_an_equals_sign_does_not_repeat_its_value() {
        for (given, says) in [
            ("--target=https://me:s3cret@app", "as in `--target <value>`"),
            ("--base=s3cret", "as in `--base <value>`"),
            ("-o=s3cret", "as in `-o <value>`"),
            ("--no-such=s3cret", "unknown option --no-such=…"),
            ("-no-such=s3cret", "unknown option -no-such=…"),
        ] {
            let e = parse(&s(&["domain", "add", "a.test", given])).unwrap_err();
            assert!(e.contains(says), "{e}");
            assert!(!e.contains("s3cret"), "{e}");
        }
        // There is no such way to write an option without a value.
        for given in ["--json", "--dry-run", "--yes", "-y"] {
            let e = parse(&s(&["config", "export", &format!("{given}=true")])).unwrap_err();
            assert_eq!(e, format!("{given} takes no value"));
        }
        let e = parse(&s(&["status", "--no-such"])).unwrap_err();
        assert_eq!(e, "unknown option --no-such");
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
