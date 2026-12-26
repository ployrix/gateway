//! `ployrix-gateway` binary.

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use ployrix_gateway::access_log::AccessLog;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway::config::GatewayConfig;
use ployrix_gateway::control::ApplyError;
use ployrix_gateway::{Gateway, process_log};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "\
ployrix-gateway --proxy <from>=<to> [--proxy ...] [--email <addr>]
ployrix-gateway [options]

Installed on a server (docs/admin/CLI.md):
  setup                      install it here as a service, with or without its panel
  manage                     sites, certificates and all the rest, in this terminal
  domain add <name> --target <address>, status, certificate list, ...
                             the same as commands; `commands` lists them all
  update                     curl -fsSL https://get.ployrix.com/gateway | sudo sh
                             brings the latest release and checks it before it runs
  uninstall

Quick start (no configuration file):
  --proxy <from>=<to>[,<to>]  serve <from> from <to>, an application or a folder;
                             repeat for more sites
                             example.com=127.0.0.1:8080   HTTPS with a certificate from
                                                          Let's Encrypt, port 80 redirects
                             http://app.lan=10.0.0.5:80   plain HTTP
                             :8080=3000                   every name on port 8080 -> 127.0.0.1:3000
                             api.example.com=10.0.0.5:80,10.0.0.6:80   two backends share it
                             www.example.com=/srv/www     the files of a folder
  --email <addr>             contact address for the certificate authority
  --acme-staging             Let's Encrypt's staging CA (untrusted certificates, for trials)
  --acme-ca <url>            another ACME directory; --acme-ca-bundle <pem> trusts a private one
  --bind <ip>                address the sites listen on (default 0.0.0.0)
  --print-config             print the configuration these flags make and exit
                             (the starting point for --config)
  State (ACME account, certificates) goes to --state-dir, else $STATE_DIRECTORY,
  else /var/lib/ployrix-gateway if it is a folder of this user,
  else ~/.local/share/ployrix-gateway.

Labels and catalogs (feature `docker`; docs/DOCKER.md, docs/CATALOGS.md):
  --docker <endpoint>        route containers labelled ployrix.gateway.enable=true;
                             unix:///var/run/docker.sock or tcp://host:port (read only)
  --consul <url>             route Consul services tagged ployrix.gateway.enable=true
                             (healthy instances; http://host:8500 or https://...)
  --nomad <url>              route Nomad native services tagged the same way
  --catalog-token-file <f>   ACL token for --consul or --nomad, read for every list
  --catalog-tls-ca <pem>     CA of an https:// --consul or --nomad address
  --catalog-allow-loopback   take instances registered at loopback addresses
                             (link-local and metadata addresses never)
                             (--docker-constraint and --docker-allow-host apply to
                             catalogs too; catalogs are read every 10 s)
  --docker-swarm             read Swarm services (labels under deploy.labels) instead of
                             containers, reached at their virtual IP; needs a manager
  --docker-network <name>    only containers on this network, reached at their address there
  --docker-constraint <k=v>  only containers that also carry this label (repeatable)
  --docker-allow-host <name> host names containers may claim: example.com or
                             *.example.com (repeatable; recommended on shared hosts)
  --docker-tls-ca <pem>      TLS to a tcp:// endpoint; with --docker-tls-cert <pem>
                             and --docker-tls-key <pem> for a client certificate
  Works alone or on top of --config / --proxy, whose routes always win.

Options:
  --config <file>            JSON configuration; re-read on SIGHUP
  --check-config <file>      validate a configuration and load its certificates, then exit
                             (0: usable, 1: not); nothing is bound or written
  --healthcheck              as the first option: ask a running gateway's admin API for
                             /healthz within 3 s and exit (0: healthy, 1: not); --ready
                             asks /readyz (a configuration is applied); with
                             --admin <addr> (default 127.0.0.1:9901) or --admin-socket
                             <path>; plain HTTP or the socket, not an admin API with TLS
  --state-dir <dir>          keeps last-known-good.json (used when --config is broken)
  --admin <addr|off>         admin API address (default 127.0.0.1:9901); off: no TCP listener;
                             an address that is not loopback needs --admin-token-file
  --admin-socket <path>      also serve the admin API on a Unix socket (mode 0660)
  --admin-token-file <file>  bearer token (>= 32 characters) for /status and /config
  --admin-tls-cert <pem>     with --admin-tls-key and --admin-client-ca: the TCP admin API
  --admin-tls-key <pem>        speaks TLS 1.3 and accepts only clients with a certificate
  --admin-client-ca <pem>      from that CA (mutual TLS, remote nodes; the token stays required)
  --drain-seconds <n>        grace period for open connections on SIGTERM (default 30)
  --log-format <text|json>   default text; RUST_LOG sets the filter (default info)
  --access-log-file <file>   one JSON object per request, Traefik's field names
  --access-log-query         keep query strings in that file (they can hold secrets)
  --access-log-max-mib <n>   begin a new file once it has this many MiB; the full one becomes
                             <file>.1, the one before it <file>.2 (default 0: never)
  --access-log-keep <n>      so many full files are kept (default 5)
                             The file and the two numbers can come from the environment
                             instead: GATEWAY_ACCESS_LOG_FILE, GATEWAY_ACCESS_LOG_MAX_MIB,
                             GATEWAY_ACCESS_LOG_KEEP (an installed gateway has them there)
  --node-id <name>           this node's name in /status (several nodes)
  --content-dir <dir>        releases the panel copies to this node (absolute; the same
                             path as the panel's --sites-dir); static and PHP roots in it
                             must be committed releases (docs/admin/HA.md)
  --content-php              allow PHP roots inside --content-dir (off: the admin token
                             could otherwise run code on this node; docs/SECURITY.md)
  --otlp-endpoint <url>      export traces as OTLP/HTTP, e.g. http://collector:4318/v1/traces
                             (feature `otel`)
  --otlp-sample <ratio>      share of new traces recorded, 0 to 1 (default 1)
  --otlp-service-name <name> service.name of the spans (default ployrix-gateway)
  --otlp-headers-file <file> `Name: value` lines sent to the collector (credentials)
  --kubernetes-controller <name>
                             serve the cluster's Gateway API objects and Ingresses for
                             GatewayClasses and IngressClasses of this controller (needs --state-dir; --config is
                             then only the template for limits, resolver, cache, ACME)
  --kubernetes-bind <ip>     address Gateway listeners bind (default 0.0.0.0)
  --kubernetes-address <ip or host>
                             where visitors reach the gateway, for the status of Gateways
                             and Ingresses; may be repeated (default: the addresses of its
                             LoadBalancer Service)
  --kubernetes-no-status     do not write status to Gateway API objects and Ingresses
  --version";

/// What to say to a word that is no option: what was probably meant.
fn unknown(word: &str) -> String {
    let all = "--help lists every option";
    // The value of `--option=value` can be a password or a token.
    let (word, value) = match word.split_once('=') {
        Some((option, _)) if word.starts_with('-') => (option, "=…"),
        _ => (word, ""),
    };
    let shown = ployrix_gateway_config::without_credentials(word);
    if !word.starts_with('-') {
        if word.contains('=') {
            return format!("'{shown}' needs --proxy before it to be a site; {all}");
        }
        if Path::new(word)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            return format!("'{word}' needs --config before it to be the configuration; {all}");
        }
    }
    // (It names one of the panel's and one of a command, too.)
    let options = USAGE
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|w| w.starts_with("--") && !["--sites-dir", "--target"].contains(w));
    let nearest = options
        .chain(ployrix_gateway::subcommand::commands())
        .map(|known| match known.strip_prefix(word) {
            // What was meant goes on where the word ends.
            Some(rest) if !rest.is_empty() => (1, known),
            _ => (steps_between(word, known), known),
        })
        .min();
    // `--option <value>`, as the usage writes one that takes a value.
    let takes_one = |known: &str| {
        (USAGE.match_indices(known)).any(|(i, _)| USAGE[i + known.len()..].starts_with(" <"))
    };
    match nearest {
        Some((0, known)) if !value.is_empty() && !takes_one(known) => {
            format!("'{known}{value}': {known} takes no value; {all}")
        }
        Some((0, known)) if !value.is_empty() => {
            format!(
                "'{known}{value}': the value is a word of its own, as in `{known} <value>`; {all}"
            )
        }
        // (A third of the letters wrong is another word.)
        Some((steps, known)) if steps <= word.trim_start_matches('-').len() / 3 => {
            format!("unknown option '{shown}{value}': did you mean {known}? ({all})")
        }
        _ => format!("unknown option '{shown}{value}'; {all}"),
    }
}

/// How many letters have to be put in, left out or changed to make `a` of
/// `b`.
fn steps_between(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut above_left = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let changed = above_left + usize::from(ca != *cb);
            above_left = row[j + 1];
            row[j + 1] = changed.min(row[j] + 1).min(above_left + 1);
        }
    }
    row[b.len()]
}

#[derive(Debug, Clone, Copy)]
enum CatalogKind {
    Consul,
    Nomad,
}

#[derive(Debug)]
struct Args {
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    /// `None`: `--admin off`, no TCP admin listener.
    admin: Option<SocketAddr>,
    admin_socket: Option<PathBuf>,
    admin_token_file: Option<PathBuf>,
    admin_tls_cert: Option<PathBuf>,
    admin_tls_key: Option<PathBuf>,
    admin_client_ca: Option<PathBuf>,
    drain: Duration,
    json_logs: bool,
    access_log: Option<PathBuf>,
    access_log_query: bool,
    /// 0: the file grows until somebody moves it.
    access_log_max_mib: Option<u32>,
    access_log_keep: Option<u32>,
    node_id: Option<String>,
    content_dir: Option<PathBuf>,
    content_php: bool,
    otlp_endpoint: Option<String>,
    otlp_sample: f64,
    otlp_service_name: String,
    otlp_headers_file: Option<PathBuf>,
    kubernetes: Option<String>,
    kubernetes_bind: std::net::IpAddr,
    kubernetes_status: bool,
    kubernetes_addresses: Vec<String>,
    proxies: Vec<String>,
    email: Option<String>,
    acme_ca: Option<String>,
    acme_staging: bool,
    acme_ca_bundle: Option<PathBuf>,
    bind: std::net::IpAddr,
    print_config: bool,
    docker: Option<String>,
    docker_network: Option<String>,
    docker_constraints: Vec<(String, String)>,
    docker_tls_ca: Option<PathBuf>,
    docker_tls_cert: Option<PathBuf>,
    docker_tls_key: Option<PathBuf>,
    docker_allow_hosts: Vec<String>,
    docker_swarm: bool,
    /// `--consul` or `--nomad`: the address is in `docker`.
    catalog: Option<CatalogKind>,
    catalog_token_file: Option<PathBuf>,
    catalog_tls_ca: Option<PathBuf>,
    catalog_allow_loopback: bool,
}

/// 1 TiB: more is a mistake.
const MAX_LOG_MIB: u32 = 1024 * 1024;
/// Each is looked for when a new file begins.
const MAX_LOG_FILES: u32 = 1000;

fn number_to(max: u32, flag: &str, value: &str) -> Result<u32, String> {
    let number = value.parse().ok().filter(|n| *n <= max);
    number.ok_or_else(|| format!("{flag}: a number from 0 to {max}"))
}

/// The file of the requests and its numbers from the environment, where the
/// unit of an installed gateway has them: a release from before these options
/// has to start with that unit too, and would end at one it does not know.
/// The numbers are for this file, not for one that a flag names. An empty
/// variable is as good as none, so a drop-in can take one back.
fn access_log_from_environment(a: &mut Args) -> Result<(), String> {
    let variable = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    let number = |name, max| {
        variable(name)
            .map(|v| number_to(max, name, &v.to_string_lossy()))
            .transpose()
    };
    if a.access_log.is_some() {
        return Ok(());
    }
    let Some(file) = variable("GATEWAY_ACCESS_LOG_FILE") else {
        return Ok(());
    };
    a.access_log = Some(file.into());
    let max_mib = number("GATEWAY_ACCESS_LOG_MAX_MIB", MAX_LOG_MIB)?;
    let keep = number("GATEWAY_ACCESS_LOG_KEEP", MAX_LOG_FILES)?;
    a.access_log_max_mib = a.access_log_max_mib.or(max_mib);
    if a.access_log_max_mib.is_some() {
        a.access_log_keep = a.access_log_keep.or(keep);
    }
    Ok(())
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        config: None,
        state_dir: None,
        admin: Some(SocketAddr::from(([127, 0, 0, 1], 9901))),
        admin_socket: None,
        admin_token_file: None,
        admin_tls_cert: None,
        admin_tls_key: None,
        admin_client_ca: None,
        drain: Duration::from_secs(30),
        json_logs: false,
        access_log: None,
        access_log_query: false,
        access_log_max_mib: None,
        access_log_keep: None,
        node_id: None,
        content_dir: None,
        content_php: false,
        otlp_endpoint: None,
        otlp_sample: 1.0,
        otlp_service_name: "ployrix-gateway".into(),
        otlp_headers_file: None,
        kubernetes: None,
        kubernetes_bind: std::net::IpAddr::from([0, 0, 0, 0]),
        kubernetes_status: true,
        kubernetes_addresses: Vec::new(),
        proxies: Vec::new(),
        email: None,
        acme_ca: None,
        acme_staging: false,
        acme_ca_bundle: None,
        bind: std::net::IpAddr::from([0, 0, 0, 0]),
        print_config: false,
        docker: None,
        docker_network: None,
        docker_constraints: Vec::new(),
        docker_tls_ca: None,
        docker_tls_cert: None,
        docker_tls_key: None,
        docker_allow_hosts: Vec::new(),
        docker_swarm: false,
        catalog: None,
        catalog_token_file: None,
        catalog_tls_ca: None,
        catalog_allow_loopback: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--config" => a.config = Some(value()?.into()),
            "--check-config" => {
                let path: PathBuf = value()?.into();
                std::process::exit(match check_config(&path) {
                    Ok(summary) => {
                        println!("{}: ok ({summary})", path.display());
                        0
                    }
                    Err(e) => {
                        eprintln!("{}: {e}", path.display());
                        1
                    }
                });
            }
            "--state-dir" => a.state_dir = Some(value()?.into()),
            "--content-dir" => a.content_dir = Some(value()?.into()),
            "--content-php" => a.content_php = true,
            "--access-log-file" => a.access_log = Some(value()?.into()),
            "--access-log-query" => a.access_log_query = true,
            "--access-log-max-mib" => {
                a.access_log_max_mib = Some(number_to(MAX_LOG_MIB, &flag, &value()?)?);
            }
            "--access-log-keep" => {
                a.access_log_keep = Some(number_to(MAX_LOG_FILES, &flag, &value()?)?);
            }
            "--admin" => {
                let v = value()?;
                a.admin = if v == "off" {
                    None
                } else {
                    Some(v.parse().map_err(|e| format!("--admin: {e}"))?)
                };
            }
            "--admin-socket" => a.admin_socket = Some(value()?.into()),
            "--admin-token-file" => a.admin_token_file = Some(value()?.into()),
            "--admin-tls-cert" => a.admin_tls_cert = Some(value()?.into()),
            "--admin-tls-key" => a.admin_tls_key = Some(value()?.into()),
            "--admin-client-ca" => a.admin_client_ca = Some(value()?.into()),
            "--kubernetes-controller" => a.kubernetes = Some(value()?),
            "--otlp-endpoint" => a.otlp_endpoint = Some(value()?),
            "--otlp-sample" => {
                a.otlp_sample = value()?
                    .parse::<f64>()
                    .ok()
                    .filter(|r| (0.0..=1.0).contains(r))
                    .ok_or("--otlp-sample: a number from 0 to 1")?;
            }
            "--otlp-service-name" => {
                let n = value()?;
                if n.is_empty() || n.len() > 128 || n.chars().any(char::is_control) {
                    return Err("--otlp-service-name: 1 to 128 printable characters".into());
                }
                a.otlp_service_name = n;
            }
            "--otlp-headers-file" => a.otlp_headers_file = Some(value()?.into()),
            "--node-id" => {
                let id = value()?;
                if id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    return Err("--node-id: 1 to 128 characters of [A-Za-z0-9._-]".into());
                }
                a.node_id = Some(id);
            }
            "--kubernetes-bind" => {
                a.kubernetes_bind = value()?
                    .parse()
                    .map_err(|e| format!("--kubernetes-bind: {e}"))?
            }
            "--kubernetes-address" => a.kubernetes_addresses.push(value()?),
            "--kubernetes-no-status" => a.kubernetes_status = false,
            "--proxy" => a.proxies.push(value()?),
            "--email" => a.email = Some(value()?),
            "--acme-ca" => a.acme_ca = Some(value()?),
            "--acme-staging" => a.acme_staging = true,
            "--acme-ca-bundle" => a.acme_ca_bundle = Some(value()?.into()),
            "--bind" => a.bind = value()?.parse().map_err(|e| format!("--bind: {e}"))?,
            "--print-config" => a.print_config = true,
            flag @ ("--docker" | "--consul" | "--nomad") => {
                if a.docker.is_some() {
                    return Err("give one of --docker, --consul and --nomad".into());
                }
                a.catalog = match flag {
                    "--consul" => Some(CatalogKind::Consul),
                    "--nomad" => Some(CatalogKind::Nomad),
                    _ => None,
                };
                a.docker = Some(value()?);
            }
            "--catalog-token-file" => a.catalog_token_file = Some(value()?.into()),
            "--catalog-tls-ca" => a.catalog_tls_ca = Some(value()?.into()),
            "--catalog-allow-loopback" => a.catalog_allow_loopback = true,
            "--docker-swarm" => a.docker_swarm = true,
            "--docker-network" => {
                let n = value()?;
                if n.is_empty() || n.len() > 255 || n.chars().any(char::is_control) {
                    return Err("--docker-network: a network name".into());
                }
                a.docker_network = Some(n);
            }
            "--docker-constraint" => {
                let c = value()?;
                match c.split_once('=') {
                    Some((k, v))
                        if !k.is_empty()
                            && !k.chars().any(char::is_control)
                            && !v.chars().any(char::is_control) =>
                    {
                        a.docker_constraints.push((k.to_owned(), v.to_owned()));
                    }
                    _ => return Err("--docker-constraint: <label>=<value>".into()),
                }
            }
            "--docker-tls-ca" => a.docker_tls_ca = Some(value()?.into()),
            "--docker-tls-cert" => a.docker_tls_cert = Some(value()?.into()),
            "--docker-tls-key" => a.docker_tls_key = Some(value()?.into()),
            "--docker-allow-host" => {
                let h = value()?;
                let name = h.strip_prefix("*.").unwrap_or(&h);
                if name.is_empty()
                    || name.len() > 253
                    || name.contains('*')
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return Err("--docker-allow-host: a host name or *.domain".into());
                }
                a.docker_allow_hosts.push(h);
            }
            "--drain-seconds" => {
                a.drain = Duration::from_secs(
                    value()?
                        .parse()
                        .map_err(|e| format!("--drain-seconds: {e}"))?,
                )
            }
            "--log-format" => match value()?.as_str() {
                "json" => a.json_logs = true,
                "text" => a.json_logs = false,
                other => return Err(format!("--log-format: unknown format '{other}'")),
            },
            "-V" | "--version" | "version" => {
                println!("ployrix-gateway {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(unknown(other)),
        }
    }
    access_log_from_environment(&mut a)?;
    let docker_only = [
        (a.docker_network.is_some(), "--docker-network"),
        (!a.docker_constraints.is_empty(), "--docker-constraint"),
        (a.docker_tls_ca.is_some(), "--docker-tls-ca"),
        (a.docker_tls_cert.is_some(), "--docker-tls-cert"),
        (a.docker_tls_key.is_some(), "--docker-tls-key"),
        (!a.docker_allow_hosts.is_empty(), "--docker-allow-host"),
        (a.docker_swarm, "--docker-swarm"),
    ];
    if a.docker.is_none()
        && let Some((_, flag)) = docker_only.iter().find(|(set, _)| *set)
    {
        return Err(format!("{flag} goes with --docker"));
    }
    let engine_only = [
        (a.docker_network.is_some(), "--docker-network"),
        (a.docker_tls_ca.is_some(), "--docker-tls-ca"),
        (a.docker_tls_cert.is_some(), "--docker-tls-cert"),
        (a.docker_tls_key.is_some(), "--docker-tls-key"),
        (a.docker_swarm, "--docker-swarm"),
    ];
    if a.catalog.is_some()
        && let Some((_, flag)) = engine_only.iter().find(|(set, _)| *set)
    {
        return Err(format!("{flag} goes with --docker, not a catalog"));
    }
    if a.catalog.is_none()
        && (a.catalog_token_file.is_some()
            || a.catalog_tls_ca.is_some()
            || a.catalog_allow_loopback)
    {
        return Err("--catalog-* flags go with --consul or --nomad".into());
    }
    if let Some(f) = &a.catalog_token_file
        && !f.is_absolute()
    {
        return Err("--catalog-token-file: an absolute path".into());
    }
    if a.docker.is_some() {
        if !cfg!(feature = "docker") {
            return Err("--docker: this build has no Docker provider (feature `docker`)".into());
        }
        if a.kubernetes.is_some() {
            return Err("--docker does not go with --kubernetes-controller".into());
        }
        #[cfg(feature = "docker")]
        if let Some(spec) = &a.docker {
            docker_provider::endpoint(&a, spec)?;
        }
        if a.print_config {
            return Err("--print-config goes with --proxy alone (Docker routes change while the gateway runs; see GET /providers)".into());
        }
        if a.acme_staging && a.acme_ca.is_some() {
            return Err("--acme-staging and --acme-ca name two CAs: pick one".into());
        }
    }
    if a.proxies.is_empty() && a.docker.is_none() {
        let quick_only = [
            (a.email.is_some(), "--email"),
            (a.acme_ca.is_some(), "--acme-ca"),
            (a.acme_staging, "--acme-staging"),
            (a.acme_ca_bundle.is_some(), "--acme-ca-bundle"),
            (a.print_config, "--print-config"),
            (!a.bind.is_unspecified(), "--bind"),
        ];
        if let Some((_, flag)) = quick_only.iter().find(|(set, _)| *set) {
            return Err(format!("{flag} goes with --proxy or --docker"));
        }
    } else if !a.proxies.is_empty() {
        if a.config.is_some() {
            return Err("--proxy and --config are two ways to configure the gateway: pick one (`--print-config` turns the flags into a file)".into());
        }
        if a.kubernetes.is_some() {
            return Err("--proxy does not go with --kubernetes-controller".into());
        }
        if a.acme_staging && a.acme_ca.is_some() {
            return Err("--acme-staging and --acme-ca name two CAs: pick one".into());
        }
        // Mistakes in the sites are reported here, plainly, before anything
        // starts (the state directory is filled in later).
        use ployrix_gateway::quick;
        let sites = a
            .proxies
            .iter()
            .map(|p| quick::parse_site(p))
            .collect::<Result<Vec<_>, _>>()?;
        quick::document(&quick::Options {
            sites,
            bind: a.bind,
            email: a.email.clone(),
            acme_directory: quick::LETS_ENCRYPT.into(),
            acme_ca_bundle: None,
            state_dir: "/".into(),
        })?;
    }
    if a.access_log.is_none() {
        let file_only = [
            (a.access_log_max_mib.is_some(), "--access-log-max-mib"),
            (a.access_log_keep.is_some(), "--access-log-keep"),
        ];
        if let Some((_, flag)) = file_only.iter().find(|(set, _)| *set) {
            return Err(format!("{flag} goes with --access-log-file"));
        }
    }
    if a.access_log_keep.is_some() && a.access_log_max_mib.is_none() {
        return Err("--access-log-keep goes with --access-log-max-mib".into());
    }
    if a.otlp_endpoint.is_some() && !cfg!(feature = "otel") {
        return Err("--otlp-endpoint: this build has no trace export (feature `otel`)".into());
    }
    if a.otlp_endpoint.is_none() && a.otlp_headers_file.is_some() {
        return Err("--otlp-headers-file needs --otlp-endpoint".into());
    }
    if a.kubernetes.is_some() {
        if !cfg!(feature = "kubernetes") {
            return Err("--kubernetes-controller: this build has no Kubernetes support (feature `kubernetes`)".into());
        }
        if a.state_dir.is_none() {
            return Err(
                "--kubernetes-controller needs --state-dir (certificates are written there)".into(),
            );
        }
    }
    Ok(a)
}

/// The log filter when `RUST_LOG` is not set. With an access log file the
/// per-request `access` events would repeat every line of that file in the
/// process log (the journal, under systemd), so they are off; `RUST_LOG`
/// still turns them back on (`RUST_LOG=info`).
fn default_log_filter(access_log_file: bool) -> &'static str {
    if access_log_file {
        "info,access=off"
    } else {
        "info"
    }
}

/// Colours in log lines only for a person at a terminal: never into a
/// file, a pipe or `docker logs`, and never with `NO_COLOR` set
/// (https://no-color.org: any non-empty value).
fn log_colours(terminal: bool, no_color: Option<std::ffi::OsString>) -> bool {
    terminal && no_color.is_none_or(|v| v.is_empty())
}

fn init_logs(json: bool, access_log_file: bool) {
    use process_log::Format;
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_log_filter(access_log_file)));
    let format = if json {
        Format::Json
    } else {
        Format::Text {
            colours: log_colours(
                std::io::stdout().is_terminal(),
                std::env::var_os("NO_COLOR"),
            ),
        }
    };
    process_log::init(format, filter);
    // A panic ends a release build on the spot; what was logged before it is
    // what explains it.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        report(panic);
        // (A debug build may go on after it, so the logs do too.)
        let limit = Duration::from_secs(1);
        if let Some(log) = ACCESS_LOG.get() {
            log.wait_written(limit);
        }
        process_log::wait_written(limit);
    }));
}

/// The file the requests are written to.
static ACCESS_LOG: OnceLock<Arc<AccessLog>> = OnceLock::new();

/// Writes the logs to their end: their writers go with the process. First the
/// one of the requests, as the other says what is missing from it. Each gets
/// `limit` at most, for a disk or a reader may take nothing.
fn finish_logs(limit: Duration) {
    if let Some(log) = ACCESS_LOG.get()
        && !log.finish(limit)
    {
        tracing::warn!(path = %log.path().display(), "the access log cannot be finished in time; its last lines are missing");
    }
    process_log::finish(limit);
}

/// What `--check-config` checks: the document as the gateway would read it
/// and every certificate file it names (ACME certificates are checked once
/// issued; their storage is not touched).
fn check_config(path: &PathBuf) -> Result<String, String> {
    let cfg = read_config(path)?;
    let provider = ployrix_gateway::tls::provider();
    for c in &cfg.certificates {
        ployrix_gateway::tls::check(c, &provider).map_err(|e| e.to_string())?;
    }
    ployrix_gateway::client_cert::check_document(&cfg).map_err(|e| e.to_string())?;
    Ok(format!(
        "{} listeners, {} routes, {} upstreams, {} certificates",
        cfg.listeners.len(),
        cfg.routes.len() + cfg.tcp_routes.len() + cfg.udp_routes.len(),
        cfg.upstreams.len(),
        cfg.certificates.len()
    ))
}

fn read_config(path: &PathBuf) -> Result<GatewayConfig, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    GatewayConfig::from_json(&bytes).map_err(|e| e.to_string())
}

/// A reload under way. A file that cannot be used is read again a few times
/// before the reload is given up: it may still be being written, and a
/// folder shared into a container from another system can show a new file
/// cut to the length of the one it replaced for a moment. The signal comes
/// once; without this the old document (and whom it lets in) would stay
/// until the next one.
#[derive(Clone, Copy)]
struct Reload {
    at: tokio::time::Instant,
    /// How many more times the file is read after this one.
    left: u32,
    /// Set from the second reading on: the generation the signal came in. A
    /// document applied since (through the admin API) is newer than it.
    since: Option<u64>,
}

impl Reload {
    const PAUSE: Duration = Duration::from_millis(500);

    fn now() -> Self {
        Self {
            at: tokio::time::Instant::now(),
            left: 3,
            since: None,
        }
    }
}

/// Raises the process's limit on open files (the soft `RLIMIT_NOFILE`) to
/// what it is allowed (the hard one). Every client and upstream connection
/// is a file; shells and service managers often start a process with a
/// soft limit of 1024 under a far higher hard one, and the gateway would
/// then refuse connections long before `limits.max_connections`.
///
/// Built with the `hosting` feature only, which brings the system-call
/// wrapper this needs; without it the limit is left as it was given.
#[cfg(all(unix, feature = "hosting"))]
fn raise_open_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let given = getrlimit(Resource::Nofile);
    // No soft limit: nothing to raise.
    let Some(soft) = given.current else { return };
    // The hard limit first. Some systems (macOS) refuse it where it is
    // above a ceiling of their own, or "unlimited": then the largest of a
    // few usual values that is accepted.
    let hard = given.maximum;
    let wanted = [hard, Some(1 << 20), Some(1 << 16), Some(10_240)];
    for want in wanted.into_iter().flatten() {
        let want = hard.map_or(want, |h| want.min(h));
        if want <= soft {
            continue;
        }
        let asked = Rlimit {
            current: Some(want),
            maximum: hard,
        };
        if setrlimit(Resource::Nofile, asked).is_ok() {
            tracing::info!(from = soft, to = want, "limit on open files raised");
            return;
        }
    }
    tracing::debug!(limit = soft, "limit on open files left as it is");
}

/// Without the `hosting` feature the limit cannot be raised (nothing in
/// the build can ask the system to): said once, with the limit in force
/// where the system shows it, so that a low one is not a surprise.
#[cfg(not(all(unix, feature = "hosting")))]
fn raise_open_files() {
    match soft_open_files() {
        Some(soft) => tracing::info!(
            soft,
            "limit on open files not raised: built without the hosting feature"
        ),
        None => {
            tracing::info!("limit on open files not raised: built without the hosting feature");
        }
    }
}

/// The soft limit on open files as Linux shows it in
/// `/proc/self/limits` (`Max open files  <soft>  <hard>  files`).
#[cfg(not(all(unix, feature = "hosting")))]
fn soft_open_files() -> Option<String> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    soft_limit_in(&limits).map(str::to_owned)
}

#[cfg(not(all(unix, feature = "hosting")))]
fn soft_limit_in(limits: &str) -> Option<&str> {
    limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?
        .split_whitespace()
        .next()
}

/// Time for the whole probe of `--healthcheck`.
const HEALTHCHECK_LIMIT: Duration = Duration::from_secs(3);

/// `ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]`:
/// one `GET /healthz` (`/readyz` with `--ready`) of a running gateway's
/// admin API, over plain HTTP or its Unix socket. Exit status 0 when the answer is 200, else 1 with
/// one line on standard error. Reads no configuration and no state
/// directory, so it runs as a container's health probe in an image that
/// holds nothing but this binary. An admin listener with TLS
/// (`--admin-tls-cert`) asks for a client certificate and is not probed:
/// use the socket, or `/healthz` from a client that has one.
fn healthcheck(args: &[String]) -> ExitCode {
    enum Target {
        Tcp(SocketAddr),
        Socket(PathBuf),
    }
    let mut target = Target::Tcp(SocketAddr::from(([127, 0, 0, 1], 9901)));
    let mut path = "/healthz";
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--ready" {
            path = "/readyz";
            continue;
        }
        let parsed = match (flag.as_str(), it.next()) {
            ("--admin", Some(v)) => v
                .parse()
                .map(Target::Tcp)
                .map_err(|e| format!("--admin: {e}")),
            ("--admin-socket", Some(v)) => Ok(Target::Socket(v.into())),
            ("--admin" | "--admin-socket", None) => Err(format!("{flag} needs a value")),
            ("--admin-tls-cert" | "--admin-tls-key" | "--admin-client-ca", _) => Err(
                "--healthcheck probes a plain or Unix socket admin listener only, not one with TLS; add --admin-socket to the gateway and probe that"
                    .to_owned(),
            ),
            _ => Err(format!(
                "--healthcheck takes --ready, --admin <addr> or --admin-socket <path>, not {flag}"
            )),
        };
        match parsed {
            Ok(t) => target = t,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }
    let deadline = std::time::Instant::now() + HEALTHCHECK_LIMIT;
    let limit = Some(HEALTHCHECK_LIMIT);
    let probed = match &target {
        Target::Tcp(addr) => std::net::TcpStream::connect_timeout(addr, HEALTHCHECK_LIMIT)
            .and_then(|s| {
                s.set_read_timeout(limit)?;
                s.set_write_timeout(limit)?;
                Ok(s)
            })
            .map_err(|e| e.to_string())
            .and_then(|s| probe(path, s, deadline)),
        #[cfg(unix)]
        Target::Socket(file) => std::os::unix::net::UnixStream::connect(file)
            .and_then(|s| {
                s.set_read_timeout(limit)?;
                s.set_write_timeout(limit)?;
                Ok(s)
            })
            .map_err(|e| e.to_string())
            .and_then(|s| probe(path, s, deadline)),
        #[cfg(not(unix))]
        Target::Socket(_) => Err("--admin-socket needs a Unix system".to_owned()),
    };
    let at = match &target {
        Target::Tcp(addr) => addr.to_string(),
        Target::Socket(path) => path.display().to_string(),
    };
    match probed {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("unhealthy: GET {path} at {at}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Asks `stream` for `path`; `Ok` when the status is 200.
fn probe(
    path: &str,
    mut stream: impl std::io::Read + std::io::Write,
    deadline: std::time::Instant,
) -> Result<(), String> {
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    // `HTTP/1.1 200`: the status line's first twelve bytes say it all.
    let mut head = [0u8; 12];
    let mut have = 0;
    while have < head.len() {
        if std::time::Instant::now() >= deadline {
            return Err("no answer in time".into());
        }
        match stream.read(&mut head[have..]) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("no answer in time".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let head = &head[..have];
    match head
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| head.strip_prefix(b"HTTP/1.0 "))
    {
        Some(b"200") => Ok(()),
        Some(status) => Err(format!("status {}", String::from_utf8_lossy(status))),
        None => Err(
            "the answer is not HTTP (a TLS admin listener cannot be probed; use --admin-socket)"
                .into(),
        ),
    }
}

/// What the program says when it is started by hand without anything.
const WELCOME: &str = "\
Ployrix Gateway

Try it, nothing is installed:
  ployrix-gateway --proxy :8080=3000                     what runs on port 3000, on port 8080
  ployrix-gateway --proxy example.com=127.0.0.1:3000     with HTTPS from Let's Encrypt
  ployrix-gateway --proxy example.com=/srv/www           the files of a folder

Install it on this server, with its panel:
  ployrix-gateway setup

Installed already:
  ployrix-gateway manage                                 in this terminal
  ployrix-gateway domain add example.com --target 3000
  ployrix-gateway status

`ployrix-gateway --help` lists every option, `ployrix-gateway commands` every command.";

fn main() -> ExitCode {
    ployrix_gateway_config::cut_off::end_quietly();
    // `ployrix-gateway setup|config|status|…`: handed to the installer or
    // admin binary next to this one, before any proxy option parsing.
    {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        // A health probe of a running gateway: nothing is parsed, read or
        // started for it.
        if raw.first().is_some_and(|a| a == "--healthcheck") {
            return healthcheck(&raw[1..]);
        }
        // Nothing at all, typed into a terminal, asks what there is. (A
        // service without options still starts and waits for its sites.)
        let by_hand = || std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if raw.is_empty() && by_hand() {
            println!("{WELCOME}");
            return ExitCode::SUCCESS;
        }
        if let Some(h) = ployrix_gateway::subcommand::handoff(&raw) {
            return ployrix_gateway::subcommand::run(&h);
        }
    }
    let mut args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // Quick mode: the state directory and the document, explained plainly
    // on failure before anything starts.
    if args.docker.is_some() && args.proxies.is_empty() {
        // Certificates for labelled containers need a state directory.
        match quick_state_dir(args.state_dir.as_ref(), true) {
            Ok(dir) => args.state_dir = Some(dir),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }
    let quick = if args.proxies.is_empty() {
        None
    } else {
        let built = quick_state_dir(args.state_dir.as_ref(), !args.print_config).and_then(|dir| {
            args.state_dir = Some(dir.clone());
            quick_config(&args, dir)
        });
        match built {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    };
    #[cfg(feature = "docker")]
    let docker = match &args.docker {
        Some(spec) => match docker_provider::endpoint(&args, spec) {
            Ok(ep) => Some(ep),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    #[cfg(not(feature = "docker"))]
    let docker: DockerEndpoint = None;
    init_logs(args.json_logs, args.access_log.is_some());
    let code = serve(args, quick, docker);
    finish_logs(Duration::from_secs(3));
    code
}

/// Serves until a signal or an error ends it.
fn serve(args: Args, quick: Option<GatewayConfig>, docker: DockerEndpoint) -> ExitCode {
    raise_open_files();
    if let Some(cfg) = &quick {
        log_quick(&args, cfg);
    }
    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    let rt = match rt_builder.build() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    let code = match rt.block_on(run(args, quick, docker)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    };
    // Without a runtime the controller would panic; it ends with the process.
    #[cfg(feature = "kubernetes")]
    if kubernetes::STILL_BUSY.load(std::sync::atomic::Ordering::Acquire) {
        std::mem::forget(rt);
        return code;
    }
    // (Dropped, it would wait for its threads without an end, and one may be
    // held by storage that does not answer.)
    rt.shutdown_timeout(LAST_WORK);
    code
}

/// How long work on other threads has to end when the gateway does. (After
/// the grace period of 30 seconds come at worst: one for the connections, two
/// for traces, this, and three for each log. The services wait 45.)
const LAST_WORK: Duration = Duration::from_secs(4);

/// Modules the flags make this process run: a document may not disable
/// them while the flags are given. The access log is not among them: it is
/// written whatever a document switches off.
fn register_process_modules(gw: &Gateway, args: &Args) {
    use ployrix_gateway::config::ModuleId;
    if args.admin.is_some() {
        gw.add_process_user(ModuleId::Admin, "--admin");
    }
    if args.admin_socket.is_some() {
        gw.add_process_user(ModuleId::Admin, "--admin-socket");
    }
    if args.otlp_endpoint.is_some() {
        gw.add_process_user(ModuleId::Observability, "--otlp-endpoint");
    }
    if args.docker.is_some() {
        gw.add_process_user(
            ModuleId::ServiceDiscovery,
            match args.catalog {
                Some(CatalogKind::Consul) => "--consul",
                Some(CatalogKind::Nomad) => "--nomad",
                None => "--docker",
            },
        );
    }
    if args.kubernetes.is_some() {
        gw.add_process_user(ModuleId::ServiceDiscovery, "--kubernetes-controller");
    }
}

/// The gateway's usual state directory (the container image's and the
/// installer's).
const DEFAULT_STATE_DIR: &str = "/var/lib/ployrix-gateway";

/// Where quick mode keeps its state: `--state-dir`, else systemd's
/// `$STATE_DIRECTORY`, else [`DEFAULT_STATE_DIR`] when it is usable (a
/// folder of the running user), else `~/.local/share/ployrix-gateway`.
fn state_dir_choice(
    given: Option<&PathBuf>,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
    default_usable: impl Fn(&Path) -> bool,
) -> Result<PathBuf, String> {
    if let Some(d) = given {
        return Ok(d.clone());
    }
    if let Some(v) = env("STATE_DIRECTORY").filter(|v| !v.is_empty()) {
        // systemd may list several, separated by ':'.
        return Ok(PathBuf::from(
            v.to_string_lossy().split(':').next().unwrap_or_default(),
        ));
    }
    let default = Path::new(DEFAULT_STATE_DIR);
    if default_usable(default) {
        return Ok(default.to_path_buf());
    }
    match env("HOME").filter(|v| !v.is_empty()) {
        Some(home) => Ok(PathBuf::from(home).join(".local/share/ployrix-gateway")),
        None => Err("no --state-dir and no $HOME to keep certificates in".into()),
    }
}

/// A folder owned by the user running the gateway (whose id is the owner
/// of `/proc/self`; without `/proc`, no folder counts). Root never takes
/// another account's folder this way.
fn own_folder(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(me) = std::fs::metadata("/proc/self").map(|m| m.uid()) else {
        return false;
    };
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() == me)
}

/// [`state_dir_choice`] for this process; created owner-only, made
/// absolute.
fn quick_state_dir(given: Option<&PathBuf>, create: bool) -> Result<PathBuf, String> {
    let dir = state_dir_choice(given, |k| std::env::var_os(k), own_folder)?;
    if !create {
        // --print-config writes nothing.
        return if dir.is_absolute() {
            Ok(dir)
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&dir))
                .map_err(|e| e.to_string())
        };
    }
    if !dir.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let dir = std::fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The ACME account key and certificate keys go below it.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} is readable by other users (mode {:o}); private keys go there: chmod 700 it or pick another --state-dir",
            dir.display(),
            mode & 0o777
        ));
    }
    Ok(dir)
}

/// The document `--proxy` and its companions describe.
fn quick_config(args: &Args, state_dir: PathBuf) -> Result<GatewayConfig, String> {
    use ployrix_gateway::quick;
    let sites = args
        .proxies
        .iter()
        .map(|p| quick::parse_site(p))
        .collect::<Result<Vec<_>, _>>()?;
    let opts = quick::Options {
        sites,
        bind: args.bind,
        email: args.email.clone(),
        acme_directory: match (&args.acme_ca, args.acme_staging) {
            (Some(url), _) => url.clone(),
            (None, true) => quick::LETS_ENCRYPT_STAGING.into(),
            (None, false) => quick::LETS_ENCRYPT.into(),
        },
        acme_ca_bundle: args.acme_ca_bundle.clone(),
        state_dir,
    };
    let doc = quick::document(&opts)?;
    if args.print_config {
        quick::folders(&opts, false)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        std::process::exit(0);
    }
    quick::ready(&opts)?;
    GatewayConfig::from_json(doc.to_string().as_bytes()).map_err(|e| e.to_string())
}

/// What quick mode serves, once logging is on.
fn log_quick(args: &Args, cfg: &GatewayConfig) {
    use ployrix_gateway::quick;
    for s in args
        .proxies
        .iter()
        .filter_map(|p| quick::parse_site(p).ok())
    {
        tracing::info!(site = %s.url(), to = %s.to, "serving");
        if let quick::To::Folder(folder) = &s.to {
            let has = |file: &str| Path::new(folder).join(file).exists();
            if !has("index.html") {
                let php = if has("index.php") {
                    ". There is an index.php, but PHP is not run here: that takes PHP-FPM and a configuration file with a `php` action (docs/CONFIGURATION.md)"
                } else {
                    ""
                };
                tracing::warn!(site = %s.url(), "there is no index.html in {folder}: / answers 404{php}");
            }
        }
        if s.scheme == quick::Scheme::Http && args.bind.is_unspecified() {
            tracing::warn!(site = %s.url(), "plain HTTP on every address of this machine; --bind 127.0.0.1 keeps it local");
        }
    }
    if let Some(acme) = &cfg.acme {
        tracing::info!(
            ca = %ployrix_gateway_config::url_without_userinfo(&acme.directory_url),
            "certificates come from this CA; using it accepts its subscriber agreement"
        );
    }
}

#[cfg(feature = "docker")]
type DockerEndpoint = Option<ployrix_gateway::docker::client::Endpoint>;
#[cfg(not(feature = "docker"))]
type DockerEndpoint = Option<std::convert::Infallible>;

/// Why the TCP admin API may not listen at `admin`, if it may not:
/// beyond loopback it needs the bearer token. Without one its protected
/// endpoints answer nobody (403) while health, readiness and metrics
/// answer that whole network: a listener nobody can administer through
/// is a mistake, not a mode. On loopback (the default) a token stays
/// optional.
fn open_admin_listener(admin: Option<SocketAddr>, has_token: bool) -> Option<String> {
    let a = admin.filter(|a| !a.ip().to_canonical().is_loopback() && !has_token)?;
    Some(format!(
        "--admin {a} is not a loopback address and needs --admin-token-file: without a token the admin API there could not be used (403) and would only show /healthz, /readyz and /metrics to that network (use a loopback address, --admin-socket, or a token; add --admin-tls-* so the token does not travel in clear)"
    ))
}

async fn run(
    args: Args,
    quick: Option<GatewayConfig>,
    #[cfg_attr(not(feature = "docker"), allow(unused_variables))] docker: DockerEndpoint,
) -> Result<(), String> {
    let token = match &args.admin_token_file {
        Some(p) => {
            // A credential file: a regular file of bounded size (a FIFO
            // or a device there never holds the start). One that group
            // or others can read is used with a warning, not refused: a
            // secret mounted into a container is readable by them as a
            // rule, and nobody else is in there.
            let raw = ployrix_gateway::tls::read_credential_file(p)
                .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            Some(AdminToken::new(&raw)?)
        }
        None => None,
    };
    let admin_tls = match (
        &args.admin_tls_cert,
        &args.admin_tls_key,
        &args.admin_client_ca,
    ) {
        (None, None, None) => None,
        (Some(cert), Some(key), Some(ca)) => {
            if args.admin.is_none() {
                return Err("--admin-tls-* need the TCP admin API (--admin <addr>)".into());
            }
            if token.is_none() {
                return Err(
                    "--admin-tls-* need --admin-token-file: mutual TLS adds to the token, it does not replace it"
                        .into(),
                );
            }
            Some(std::sync::Arc::new(
                ployrix_gateway::admin_tls::AdminTls::load(
                    ployrix_gateway::admin_tls::AdminTlsFiles {
                        cert: cert.clone(),
                        key: key.clone(),
                        client_ca: ca.clone(),
                    },
                )?,
            ))
        }
        _ => {
            return Err(
                "--admin-tls-cert, --admin-tls-key and --admin-client-ca go together".into(),
            );
        }
    };
    if let Some(problem) = open_admin_listener(args.admin, token.is_some()) {
        return Err(problem);
    }
    if let Some(a) = args.admin
        && !a.ip().is_loopback()
        && admin_tls.is_none()
    {
        tracing::warn!(address = %a, "the admin API listens on a non-loopback address without mutual TLS: the bearer token travels in clear");
    }
    if args.admin.is_none() && args.admin_socket.is_none() {
        return Err("--admin off needs --admin-socket: the gateway would have no admin API".into());
    }
    let gw = Gateway::new(args.state_dir.clone());
    // Client connections are served by one single-threaded worker per core
    // (`connection_workers.rs`: an even wait under saturation). `GATEWAY_CONNECTION_WORKERS`
    // sets another count; 0 serves them on the shared runtime as before.
    if ployrix_gateway::connection_workers::configured().is_none() {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        gw.start_connection_workers(cores)
            .map_err(|e| format!("cannot start the connection workers: {e}"))?;
    }
    if let Some(id) = &args.node_id {
        gw.set_node_id(id.clone());
    }
    if let Some(dir) = &args.content_dir {
        gw.set_content(std::sync::Arc::new(
            ployrix_gateway::content::ContentStore::open(dir)?.allow_php(args.content_php),
        ));
    } else if args.content_php {
        return Err("--content-php needs --content-dir".into());
    }
    register_process_modules(&gw, &args);
    process_log::count_lost(gw.metrics());
    if let Some(p) = &args.access_log {
        let options = ployrix_gateway::access_log::Options {
            query: args.access_log_query,
            turn_over: args.access_log_max_mib.filter(|mib| *mib > 0).map(|mib| {
                ployrix_gateway::access_log::TurnOver {
                    max_bytes: u64::from(mib) * 1024 * 1024,
                    keep: args.access_log_keep.unwrap_or(5),
                }
            }),
        };
        let log = AccessLog::open_with(p, options)
            .map_err(|e| format!("cannot open the access log {}: {e}", p.display()))?;
        gw.set_access_log(ACCESS_LOG.get_or_init(|| log).clone());
    }
    #[cfg(feature = "otel")]
    let traces = match &args.otlp_endpoint {
        Some(endpoint) => Some(ployrix_gateway::otel::install(
            ployrix_gateway::otel::Settings {
                endpoint: endpoint.clone(),
                service_name: args.otlp_service_name.clone(),
                sample_ratio: args.otlp_sample,
                headers: match &args.otlp_headers_file {
                    Some(p) => ployrix_gateway::otel::read_headers(p)?,
                    None => Vec::new(),
                },
                node_id: args.node_id.clone(),
            },
        )?),
        None => None,
    };

    // In Kubernetes mode the --config file is only a template; the last
    // known good document is served until the cluster has been read.
    let template = match (&args.kubernetes, &args.config) {
        (Some(_), Some(path)) => Some(read_config(path)?),
        (Some(_), None) => {
            Some(GatewayConfig::from_json(br#"{"version":1}"#).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    // Startup order: the --config file, else the last known good document,
    // else start empty and wait for the admin API.
    // With Docker labels, a broken --config stops the start: the last known
    // good document already holds container routes and cannot be the base.
    if args.docker.is_some()
        && let Some(path) = &args.config
    {
        read_config(path)?;
    }
    let from_file = if args.kubernetes.is_some() {
        None
    } else if let Some(cfg) = quick {
        // The flags are the configuration: never an older document.
        Some(Ok(cfg))
    } else {
        args.config.as_ref().map(read_config)
    };
    let mut from_lkg = false;
    // What the last known good document, when it is the one served, has
    // that this build cannot run.
    let mut left_out = Vec::new();
    let initial = match from_file {
        Some(Ok(cfg)) => Some(cfg),
        Some(Err(e)) => {
            tracing::error!(error = %e, "the configuration file is unusable; trying the last known good configuration");
            match gw.read_lkg() {
                Some(Ok(lkg)) => {
                    from_lkg = true;
                    left_out = lkg.left_out;
                    Some(lkg.config)
                }
                Some(Err(lkg)) => {
                    return Err(format!("configuration file: {e}; last known good: {lkg}"));
                }
                None => {
                    return Err(format!(
                        "configuration file: {e}; no last known good configuration"
                    ));
                }
            }
        }
        None => match gw.read_lkg() {
            Some(Ok(lkg)) => {
                from_lkg = true;
                left_out = lkg.left_out;
                Some(lkg.config)
            }
            Some(Err(e)) => {
                tracing::warn!(error = %e, "ignoring the last known good configuration");
                None
            }
            None => None,
        },
    };
    // A document that disables a module this process runs because of its
    // flags cannot start: name the module, the flag and the fix; the last
    // known good document is the fallback for a file that does it.
    let initial = match initial {
        Some(cfg) => {
            let source = if from_lkg {
                "the last known good configuration".to_owned()
            } else {
                args.config.as_ref().map_or_else(
                    || "the configuration".to_owned(),
                    |p| format!("the configuration file {}", p.display()),
                )
            };
            match flags_conflict(&gw, &cfg, &source) {
                None => Some(cfg),
                Some(msg) if from_lkg || args.docker.is_some() => return Err(msg),
                Some(msg) => match gw.read_lkg() {
                    Some(Ok(lkg))
                        if flags_conflict(
                            &gw,
                            &lkg.config,
                            "the last known good configuration",
                        )
                        .is_none() =>
                    {
                        tracing::warn!(error = %msg, "falling back to the last known good configuration");
                        from_lkg = true;
                        left_out = lkg.left_out;
                        Some(lkg.config)
                    }
                    _ => return Err(msg),
                },
            }
        }
        None => None,
    };
    #[cfg(feature = "docker")]
    let docker_base = match (&args.docker, &initial) {
        (None, _) => None,
        // The file or the flags are the base; with neither, an empty one
        // (the last known good document is served until Docker answers).
        (Some(_), Some(cfg)) if args.config.is_some() || !args.proxies.is_empty() => {
            Some(serde_json::to_value(cfg).map_err(|e| e.to_string())?)
        }
        (Some(_), _) => Some(serde_json::json!({"version": 1})),
    };
    // The base is the last known good document (the file was unusable):
    // what is built on it is checked as a stored document.
    #[cfg(feature = "docker")]
    let docker_stored_base = docker_base
        .as_ref()
        .filter(|_| from_lkg && (args.config.is_some() || !args.proxies.is_empty()))
        .cloned();
    // What the base lacks of that document: the provider applies with it,
    // so the stored file keeps those parts and `/status` reports them.
    #[cfg(feature = "docker")]
    let docker_stored_left_out = if docker_stored_base.is_some() {
        left_out.clone()
    } else {
        Vec::new()
    };
    if let Some(config) = initial {
        let applied = if from_lkg {
            gw.apply_stored(ployrix_gateway::control::StoredConfig { config, left_out })
                .await
        } else {
            gw.apply(config).await
        };
        applied.map_err(|e| format!("initial configuration: {e}"))?;
    } else if args.docker.is_some() {
        tracing::info!("no configuration yet; waiting for the containers' labels");
    } else if args.kubernetes.is_some() {
        tracing::info!("no configuration yet; waiting for the cluster");
    } else {
        tracing::info!("no configuration yet; waiting for PUT /config on the admin API");
        if token.is_none() {
            tracing::warn!(
                "nobody can send one: PUT /config needs --admin-token-file. To serve a site at once: ployrix-gateway --proxy <your domain>=127.0.0.1:8080 (--help shows every way)"
            );
        }
    }

    if !args.proxies.is_empty() {
        let sites = args
            .proxies
            .iter()
            .filter_map(|p| ployrix_gateway::quick::parse_site(p).ok())
            .collect();
        tokio::spawn(ployrix_gateway::quick::tell_of_absent(sites));
    }

    // Before the admin API listens: from its first request on, a pushed
    // configuration is refused.
    if args.docker.is_some() {
        gw.set_config_owner(
            "the configuration comes from Docker labels (--docker) on top of --config or --proxy; change those instead"
                .into(),
        );
    } else if args.kubernetes.is_some() {
        gw.set_config_owner(
            "the configuration comes from the Kubernetes cluster (--kubernetes-controller); change its Gateway API resources and Ingresses instead"
                .into(),
        );
    }

    if let Some(addr) = args.admin {
        let admin_listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
            let why = ployrix_gateway::control::why_not_bound(&e, addr);
            format!(
                "admin API cannot bind {addr}: {e}{why}; --admin takes another address, or off together with --admin-socket"
            )
        })?;
        // The bound address: `--admin 127.0.0.1:0` picks a free port.
        let addr = admin_listener.local_addr().unwrap_or(addr);
        tracing::info!(address = %addr, token = token.is_some(), mtls = admin_tls.is_some(), "admin API listening");
        match admin_tls {
            Some(tls) => tokio::spawn(ployrix_gateway::admin_tls::serve(
                admin_listener,
                tls,
                gw.clone(),
                token.clone(),
            )),
            None => tokio::spawn(admin::serve(admin_listener, gw.clone(), token.clone())),
        };
    }
    if let Some(path) = &args.admin_socket {
        #[cfg(unix)]
        {
            let l = admin::bind_unix(path)
                .map_err(|e| format!("admin API cannot bind {}: {e}", path.display()))?;
            tracing::info!(socket = %path.display(), token = token.is_some(), "admin API listening");
            tokio::spawn(admin::serve_unix(l, gw.clone(), token));
        }
        #[cfg(not(unix))]
        return Err(format!(
            "--admin-socket {}: Unix sockets need a Unix system",
            path.display()
        ));
    }

    #[cfg(feature = "docker")]
    let docker_base_tx = match (docker, docker_base) {
        (Some(endpoint), Some(base)) => {
            let (tx, rx) = tokio::sync::watch::channel(base);
            tokio::spawn(ployrix_gateway::docker::provider::run(
                ployrix_gateway::docker::provider::Provider {
                    endpoint,
                    settings: docker_provider::settings(&args)?,
                    base: rx,
                    stored_base: docker_stored_base,
                    stored_left_out: docker_stored_left_out,
                    swarm: args.docker_swarm,
                    catalog: docker_provider::catalog(&args),
                },
                gw.clone(),
            ));
            Some(tx)
        }
        _ => None,
    };

    // (Ends with this function, before the runtime does.)
    #[cfg(feature = "kubernetes")]
    let _controller = match (args.kubernetes.clone(), template, args.state_dir.clone()) {
        (Some(name), Some(template), Some(state_dir)) => {
            let admin = args
                .admin
                .ok_or("--kubernetes needs the TCP admin API (--admin <addr>)")?;
            let controller =
                kubernetes::start(gw.clone(), &args, name, template, state_dir, admin.port());
            Some(controller.await?)
        }
        _ => None,
    };
    #[cfg(not(feature = "kubernetes"))]
    let _ = template;

    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut reload: Option<Reload> = None;
    loop {
        tokio::select! {
            _ = hup.recv() => match &args.config {
                Some(_) if args.kubernetes.is_some() => {
                    tracing::info!("SIGHUP ignored: the configuration comes from the cluster");
                }
                Some(_) => reload = Some(Reload::now()),
                None if !args.proxies.is_empty() => {
                    tracing::info!("SIGHUP ignored: the configuration comes from --proxy");
                }
                None => tracing::info!("SIGHUP ignored: no --config file"),
            },
            // The signals below are heard between two readings.
            () = tokio::time::sleep_until(reload.map_or_else(tokio::time::Instant::now, |r| r.at)),
                if reload.is_some() =>
            {
                let (Some(this), Some(path)) = (reload.take(), &args.config) else { continue };
                match read_config(path) {
                    #[cfg(feature = "docker")]
                    Ok(cfg) if docker_base_tx.is_some() => {
                        // The provider merges the new file with the containers.
                        if let (Some(tx), Ok(v)) = (&docker_base_tx, serde_json::to_value(&cfg)) {
                            let _ = tx.send(v);
                        }
                    }
                    Ok(cfg) => {
                        if let Err(e @ ApplyError::Stale { .. }) = gw.apply_if(cfg, this.since).await {
                            tracing::warn!(error = %e, "reload given up: another configuration was applied while the file was read again");
                        }
                    }
                    Err(e) if this.left > 0 => {
                        tracing::info!(error = %e, "the configuration file cannot be used; reading it again");
                        let since = match this.since {
                            Some(g) => Some(g),
                            None => Some(gw.status().await.generation),
                        };
                        reload = Some(Reload {
                            at: tokio::time::Instant::now() + Reload::PAUSE,
                            left: this.left - 1,
                            since,
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "reload skipped; previous configuration stays live");
                        let since = this.since;
                        // Containers that come and go raise the generation
                        // too; that says nothing about the file.
                        #[cfg(feature = "docker")]
                        let since = since.filter(|_| docker_base_tx.is_none());
                        gw.reload_failed(&e, since).await;
                    }
                }
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    tracing::info!(grace_seconds = args.drain.as_secs(), "draining");
    if gw.drain(args.drain).await {
        tracing::info!("all connections closed");
    } else {
        tracing::warn!("grace period over; closing remaining connections");
    }
    // (Also when none is left: one that has just gone may have a request
    // that does not know it yet.)
    if !gw.close_connections(Duration::from_secs(1)).await {
        tracing::warn!("a connection cannot be ended; its requests may be missing from the log");
    }
    // Flushing waits for the exporter's thread, which needs this runtime.
    #[cfg(feature = "otel")]
    if let Some(t) = traces {
        let _ = tokio::task::spawn_blocking(move || drop(t)).await;
    }
    Ok(())
}

#[cfg(feature = "kubernetes")]
mod kubernetes {
    use ployrix_gateway::Gateway;
    use ployrix_gateway::config::GatewayConfig;
    use ployrix_gateway::kubernetes::{self as k8s, ControllerSettings, Options};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;

    /// Pause before the controller is started again.
    const RETRY: std::time::Duration = std::time::Duration::from_secs(10);

    /// How long the end of the process waits for the controller, which may be
    /// translating a large cluster.
    const STOP: std::time::Duration = std::time::Duration::from_secs(5);

    /// The controller did not end in time, and is not to lose the runtime.
    pub static STILL_BUSY: AtomicBool = AtomicBool::new(false);

    /// The running controller; it ends when this is dropped.
    pub struct Controller {
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        ended: std::sync::mpsc::Receiver<()>,
        wait: std::time::Duration,
    }

    impl Drop for Controller {
        fn drop(&mut self) {
            drop(self.stop.take());
            // (An error also when the thread has ended.)
            if self.ended.recv_timeout(self.wait) == Err(RecvTimeoutError::Timeout) {
                STILL_BUSY.store(true, Ordering::Release);
            }
        }
    }

    /// Runs `work` on a thread of its own with the timers and tasks of this
    /// runtime. Each round of the controller takes much memory for a moment.
    /// On the threads of the runtime it would be another one each time, and
    /// every one of them keeps some of it.
    fn on_its_own_thread(
        work: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Controller, String> {
        let runtime = tokio::runtime::Handle::current();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (end, ended) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("kubernetes".into())
            .spawn(move || {
                runtime.block_on(async {
                    tokio::select! {
                        () = work => {}
                        _ = stopped => {}
                    }
                });
                drop(end);
            })
            .map_err(|e| format!("Kubernetes: cannot start a thread: {e}"))?;
        Ok(Controller {
            stop: Some(stop),
            ended,
            wait: STOP,
        })
    }

    /// Connects to the cluster and runs the controller in the background.
    /// A cluster that cannot be read (no answer, no Gateway API CRDs, a
    /// listing refused) is logged and tried again.
    pub async fn start(
        gw: Arc<Gateway>,
        args: &super::Args,
        controller_name: String,
        template: GatewayConfig,
        state_dir: PathBuf,
        admin_port: u16,
    ) -> Result<Controller, String> {
        let addresses = (args.kubernetes_addresses.iter())
            .map(|a| a.parse())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("--kubernetes-address: {e}"))?;
        let client = k8s::client()
            .await
            .map_err(|e| format!("Kubernetes: {e}"))?;
        // What the pod in deploy/kubernetes has, when it cannot be read.
        let memory = ployrix_gateway::memory::limit().unwrap_or(512 << 20);
        let settings = ControllerSettings {
            options: Options {
                controller_name,
                bind: args.kubernetes_bind,
                template,
                reserved_ports: [admin_port].into(),
                // The pod's own addresses (downward API): an endpoint
                // there would send requests back into the gateway.
                own_ips: std::env::var("POD_IPS")
                    .or_else(|_| std::env::var("POD_IP"))
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(|s| s.trim().parse().ok())
                    .collect(),
                memory,
            },
            state_dir,
            write_status: args.kubernetes_status,
            addresses,
            start_limit: k8s::START_LIMIT,
            look_again: k8s::LOOK_AGAIN,
        };
        on_its_own_thread(async move { k8s::serve(client, settings, gw, RETRY).await })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;

        #[tokio::test(flavor = "multi_thread")]
        async fn the_controller_has_a_thread_and_ends_when_it_is_dropped() {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let controller = on_its_own_thread(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let here = std::thread::current();
                    let _ = tx.send(here.name().map(str::to_owned));
                }
            })
            .expect("thread");
            for _ in 0..3 {
                assert_eq!(rx.recv().await.flatten().as_deref(), Some("kubernetes"));
            }
            drop(controller);
            // Its end is awaited, so nothing is sent any more.
            while rx.try_recv().is_ok() {}
            assert!(rx.recv().await.is_none());
            assert!(!STILL_BUSY.load(Ordering::Acquire));

            // One that is busy for longer is left alone, and that is known.
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let (go, goes) = std::sync::mpsc::channel::<()>();
            let mut controller = on_its_own_thread(async move {
                let _ = tx.send(());
                let _ = tokio::task::block_in_place(|| goes.recv());
                tokio::time::sleep(Duration::from_millis(1)).await;
                let _ = tx.send(());
            })
            .expect("thread");
            controller.wait = Duration::from_millis(50);
            assert!(rx.recv().await.is_some());
            drop(controller);
            assert!(STILL_BUSY.load(Ordering::Acquire));
            drop(go);
            assert!(rx.recv().await.is_none());
        }
    }
}

#[cfg(feature = "docker")]
mod docker_provider {
    use super::Args;
    use ployrix_gateway::docker::{catalog, client, merge};

    pub fn catalog(args: &Args) -> Option<catalog::Catalog> {
        args.catalog.map(|k| catalog::Catalog {
            kind: match k {
                super::CatalogKind::Consul => catalog::Kind::Consul,
                super::CatalogKind::Nomad => catalog::Kind::Nomad,
            },
            token_file: args.catalog_token_file.clone(),
            allow_loopback: args.catalog_allow_loopback,
        })
    }

    pub fn endpoint(args: &Args, spec: &str) -> Result<client::Endpoint, String> {
        if args.catalog.is_some() {
            return client::http_endpoint(spec, args.catalog_tls_ca.clone());
        }
        client::endpoint(
            spec,
            &client::TlsFiles {
                ca: args.docker_tls_ca.clone(),
                cert: args.docker_tls_cert.clone(),
                key: args.docker_tls_key.clone(),
            },
        )
    }

    pub fn settings(args: &Args) -> Result<merge::Settings, String> {
        use ployrix_gateway::quick;
        Ok(merge::Settings {
            network: args.docker_network.clone(),
            constraints: args.docker_constraints.clone(),
            bind: args.bind,
            acme_directory: match (&args.acme_ca, args.acme_staging) {
                (Some(url), _) => url.clone(),
                (None, true) => quick::LETS_ENCRYPT_STAGING.into(),
                (None, false) => quick::LETS_ENCRYPT.into(),
            },
            acme_email: args.email.clone(),
            acme_ca_bundle: match &args.acme_ca_bundle {
                Some(p) => Some(
                    p.to_str()
                        .ok_or("--acme-ca-bundle: the path is not UTF-8")?
                        .to_owned(),
                ),
                None => None,
            },
            state_dir: args
                .state_dir
                .clone()
                .ok_or("the Docker provider needs a state directory")?,
            allow_hosts: args.docker_allow_hosts.clone(),
        })
    }
}

/// Why `cfg` cannot start with this process's flags, if it cannot: the
/// module, the flag and both ways out.
fn flags_conflict(gw: &Gateway, cfg: &GatewayConfig, source: &str) -> Option<String> {
    let found = gw.process_conflicts(cfg);
    if found.is_empty() {
        return None;
    }
    Some(
        found
            .into_iter()
            .map(|(m, flags)| {
                format!(
                    "{source} disables the {m} module (modules.{m}) but this gateway was started with {}, which needs it; \
                     either start without {} or enable the module in that document (remove modules.{m}: false)",
                    flags.join(", "),
                    flags.join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
    )
}

#[cfg(all(test, unix, feature = "hosting"))]
mod tests {
    use rustix::process::{Resource, getrlimit};

    #[test]
    fn the_limit_on_open_files_is_raised_to_what_is_allowed() {
        let before = getrlimit(Resource::Nofile);
        super::raise_open_files();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(
            after.maximum, before.maximum,
            "the hard limit is not touched"
        );
        match (before.current, after.current) {
            (None, now) => assert_eq!(now, None),
            (Some(was), now) => {
                assert!(now.is_none_or(|n| n >= was), "{was} became {now:?}");
                // Where the system takes the hard limit as it is.
                #[cfg(target_os = "linux")]
                assert_eq!(now, before.maximum.or(now));
            }
        }
        // A second call finds nothing to do.
        super::raise_open_files();
        assert_eq!(getrlimit(Resource::Nofile).current, after.current);
    }
}

#[cfg(all(test, not(all(unix, feature = "hosting"))))]
mod tests {
    #[test]
    fn the_soft_limit_is_read_from_the_systems_table() {
        let table = "Limit                     Soft Limit           Hard Limit           Units\n\
                     Max processes             63304                63304                processes\n\
                     Max open files            1024                 524288               files\n";
        assert_eq!(super::soft_limit_in(table), Some("1024"));
        assert_eq!(
            super::soft_limit_in("Max open files  unlimited unlimited files"),
            Some("unlimited")
        );
        assert_eq!(super::soft_limit_in("nothing"), None);
    }
}

#[cfg(test)]
mod log_tests {
    use super::{init_logs, log_colours};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Set for the process that plays a gateway about to panic.
    const PLAY: &str = "PLOYRIX_TEST_PANIC_AFTER_LINES";

    /// This test program once more, as a process that logs so many lines and
    /// panics. As in a release build, that is its end.
    fn panicking(lines: &str) -> Command {
        let mut program = Command::new(std::env::current_exe().expect("this program"));
        program
            .args([
                "--exact",
                "log_tests::what_was_logged_before_a_panic_is_written",
            ])
            .arg("--nocapture")
            .env(PLAY, lines)
            .env_remove("RUST_LOG")
            .stderr(Stdio::null());
        program
    }

    #[test]
    fn what_was_logged_before_a_panic_is_written() {
        if let Some(lines) = std::env::var(PLAY).ok().and_then(|n| n.parse().ok()) {
            init_logs(false, false);
            for n in 0_u32..lines {
                tracing::info!("line {n}.");
            }
            let _ = std::panic::catch_unwind(|| panic!("the end"));
            std::process::abort();
        }
        let out = panicking("5000").output().expect("run");
        assert!(!out.status.success());
        let log = String::from_utf8_lossy(&out.stdout);
        for n in [0, 2500, 4999] {
            assert!(log.contains(&format!("line {n}.\n")), "no line {n}");
        }

        // Nobody reads: the end does not wait for that.
        let started = Instant::now();
        let mut unread = panicking("5000")
            .stdout(Stdio::piped())
            .spawn()
            .expect("run");
        while unread.try_wait().expect("wait").is_none() {
            assert!(started.elapsed() < Duration::from_secs(20), "it hangs");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn logs_have_colour_only_on_a_terminal_without_no_color() {
        assert!(log_colours(true, None));
        assert!(log_colours(true, Some("".into())));
        assert!(!log_colours(true, Some("1".into())));
        assert!(!log_colours(false, None), "docker logs, pipes and files");
    }
}

#[cfg(test)]
mod state_dir_tests {
    use super::state_dir_choice;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn quick_mode_keeps_state_in_the_usual_folder_when_it_is_its_own() {
        let usable = |p: &Path| p == Path::new("/var/lib/ployrix-gateway");
        let unusable = |_: &Path| false;
        // A container without HOME (the image runs as a user with none).
        assert_eq!(
            state_dir_choice(None, env(&[("HOME", "/")]), usable),
            Ok(PathBuf::from("/var/lib/ployrix-gateway"))
        );
        assert_eq!(
            state_dir_choice(None, env(&[]), usable),
            Ok(PathBuf::from("/var/lib/ployrix-gateway"))
        );
        // The given folder and systemd's come first.
        let given = PathBuf::from("/srv/state");
        assert_eq!(
            state_dir_choice(Some(&given), env(&[("STATE_DIRECTORY", "/x")]), usable),
            Ok(given)
        );
        assert_eq!(
            state_dir_choice(None, env(&[("STATE_DIRECTORY", "/run/a:/run/b")]), usable),
            Ok(PathBuf::from("/run/a"))
        );
        // Someone else's (or no) usual folder: the user's own.
        assert_eq!(
            state_dir_choice(None, env(&[("HOME", "/home/me")]), unusable),
            Ok(PathBuf::from("/home/me/.local/share/ployrix-gateway"))
        );
        assert!(state_dir_choice(None, env(&[]), unusable).is_err());
    }
}
