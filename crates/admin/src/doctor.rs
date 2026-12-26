//! `ployrix-gateway-admin doctor`: Ployrix Doctor on the command line.
//!
//! Doctor lives in the admin binary, not in `ployrix-gateway`: it is a
//! control-plane tool (ADR G0008), it reuses the admin process's client
//! for the gateway's admin API, the panel runs the same engine in this
//! process (G-DOC-06), and the data-plane binary keeps its size and its
//! attack surface. It changes nothing: it reads the document and system
//! files, `GET`s the admin API's read-only endpoints and makes bounded
//! `GET` requests to the names it is given. No prompt is ever shown, so it
//! runs unattended in CI.

use crate::client::{json_line, unknown_word};
use crate::gateway::{Endpoint, GatewayApi};
use ployrix_gateway_config::without_credentials;
use ployrix_gateway_doctor::finding::{EXIT_ERROR, Report};
use ployrix_gateway_doctor::{Area, Inputs, host, live, net, probe, render};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
ployrix-gateway-admin doctor — read-only diagnostics of a Ployrix Gateway

USAGE:
  ployrix-gateway-admin doctor [--config <file>] [--gateway-token-file <file>]
                               [--domain <name>]... [--security | --performance]
                               [--json] [--verbose] [--fix --dry-run]

WHAT TO EXAMINE (at least one):
  --config <file>             a gateway document (offline: settings, certificate files)
  --gateway-token-file <file> the running gateway through its admin API (read-only GETs)
  --gateway-admin <addr|unix:/path>
                              where that API listens [127.0.0.1:9901]
  --domain <name>             probe a public name from here: DNS, TLS, redirects,
                              headers, page (repeatable; at most 20)

OPTIONS:
  --security | --performance  only checks of that area
  --json                      the report as JSON (schema ployrix-doctor/1)
  --verbose                   also list passed checks in the table
  --fix --dry-run             show the configuration changes findings propose and
                              whether the changed document validates; nothing is
                              written (apply changes in the panel)
  --no-host                   skip host checks (when not on the gateway's host)
  --state-dir <dir>           the gateway's state directory, for free space
                              [/var/lib/ployrix-gateway when it exists]
  --probe-upstreams           with --config only: TCP-connect to each upstream target
  --allow-private             let --domain probes reach private and loopback
                              addresses, for the gateway's own names only
                              (link-local and metadata addresses: never)
  --ca-bundle <pem>           trust these CAs as well as the public roots
  --http-port <n> --https-port <n>
                              the ports --domain probes use [80, 443]

EXIT STATUS:
  0  nothing above a recommendation    2  at least one critical finding
  1  at least one warning              3  Doctor could not run (usage, input)";

/// Largest document read.
const MAX_DOC: u64 = 32 * 1024 * 1024;
/// Most names probed in one run.
const MAX_DOMAINS: usize = 20;

#[derive(Debug, Default)]
struct Args {
    config: Option<PathBuf>,
    gateway_admin: Option<Endpoint>,
    token_file: Option<PathBuf>,
    domains: Vec<String>,
    area: Option<Area>,
    json: bool,
    verbose: bool,
    fix: bool,
    dry_run: bool,
    no_host: bool,
    state_dir: Option<PathBuf>,
    probe_upstreams: bool,
    allow_private: bool,
    ca_bundle: Option<PathBuf>,
    http_port: Option<u16>,
    https_port: Option<u16>,
}

/// The options, before it is looked at whether they go together.
fn read(args: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        let port = |s: String, name: &str| {
            s.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("{name}: a port number"))
        };
        match arg.as_str() {
            "--config" => a.config = Some(PathBuf::from(val(arg)?)),
            "--gateway-admin" => {
                a.gateway_admin =
                    Some(Endpoint::parse(&val(arg)?).map_err(|e| format!("--gateway-admin {e}"))?)
            }
            "--gateway-token-file" => a.token_file = Some(PathBuf::from(val(arg)?)),
            "--domain" => {
                let d = val(arg)?.trim_end_matches('.').to_ascii_lowercase();
                if !ployrix_gateway_config::is_dns_name(&d) {
                    return Err(format!(
                        "--domain {}: a host name (no scheme, port or path)",
                        without_credentials(&d)
                    ));
                }
                if !a.domains.contains(&d) {
                    a.domains.push(d);
                }
            }
            "--security" => a.area = Some(Area::Security),
            "--performance" => a.area = Some(Area::Performance),
            "--json" => a.json = true,
            "--verbose" => a.verbose = true,
            "--fix" => a.fix = true,
            "--dry-run" => a.dry_run = true,
            "--no-host" => a.no_host = true,
            "--state-dir" => a.state_dir = Some(PathBuf::from(val(arg)?)),
            "--probe-upstreams" => a.probe_upstreams = true,
            "--allow-private" => a.allow_private = true,
            "--ca-bundle" => a.ca_bundle = Some(PathBuf::from(val(arg)?)),
            "--http-port" => a.http_port = Some(port(val(arg)?, arg)?),
            "--https-port" => a.https_port = Some(port(val(arg)?, arg)?),
            s if s.starts_with('-') => {
                return Err(unknown_word(s, |option| read(&[option.to_owned()])));
            }
            s => return Err(format!("unknown argument {}", without_credentials(s))),
        }
    }
    Ok(a)
}

fn parse(args: &[String]) -> Result<Args, String> {
    let a = read(args)?;
    if a.config.is_none() && a.token_file.is_none() && a.domains.is_empty() {
        return Err("nothing to examine: give --config, --gateway-token-file or --domain".into());
    }
    if a.gateway_admin.is_some() && a.token_file.is_none() {
        return Err("--gateway-admin needs --gateway-token-file".into());
    }
    if a.fix && !a.dry_run {
        return Err("Doctor does not change the configuration: use --fix --dry-run to see the proposed changes, then apply them in the panel (versioned, with rollback and audit)".into());
    }
    if a.dry_run && !a.fix {
        return Err("--dry-run goes with --fix".into());
    }
    if a.fix && a.config.is_none() && a.token_file.is_none() {
        return Err("--fix --dry-run needs a document: --config or --gateway-token-file".into());
    }
    if a.domains.len() > MAX_DOMAINS {
        return Err(format!("at most {MAX_DOMAINS} --domain names per run"));
    }
    Ok(a)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > MAX_DOC {
        return Err(format!("{}: larger than {MAX_DOC} bytes", path.display()));
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .take(MAX_DOC)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(buf)
}

/// The folder of an installed gateway's access log, when there is one on
/// this server (its files are at `root`, `/`): what fills up with requests.
pub(crate) fn access_log_dir(root: &Path) -> Option<(String, PathBuf)> {
    let d = root.join("var/log/ployrix-gateway");
    d.is_dir().then(|| ("access log".into(), d))
}

/// Reads what the admin API says, never failing: a problem becomes the
/// `LIVE-001` finding.
pub(crate) async fn fetch_live(api: &GatewayApi) -> (live::LiveData, Option<Vec<u8>>) {
    let mut data = live::LiveData {
        endpoint: api.addr().to_string(),
        ..live::LiveData::default()
    };
    match api.get("/status").await {
        Ok(a) if a.status.is_success() => data.status = Some(a.json()),
        Ok(a) => data.error = Some(format!("GET /status answered {}", a.status)),
        Err(e) => data.error = Some(e),
    }
    if data.status.is_none() {
        return (data, None);
    }
    if let Ok(a) = api.get("/providers").await
        && a.status.is_success()
    {
        data.providers = Some(a.json());
    }
    let doc = match api.get("/config").await {
        Ok(a) if a.status.is_success() => Some(a.body.to_vec()),
        _ => None,
    };
    (data, doc)
}

async fn run_args(a: Args) -> Result<(Report, bool, bool), String> {
    let document = match &a.config {
        Some(p) => Some((p.display().to_string(), read_bounded(p)?)),
        None => None,
    };
    let (live_data, live_doc) = match &a.token_file {
        Some(t) => {
            let ep = a
                .gateway_admin
                .clone()
                .unwrap_or(Endpoint::Tcp(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    9901,
                ))));
            let api = GatewayApi::new(ep, t.clone())?;
            let (d, doc) = fetch_live(&api).await;
            (Some(d), doc)
        }
        None => (None, None),
    };
    let examined: Option<ployrix_gateway_config::GatewayConfig> = document
        .as_ref()
        .and_then(|d| ployrix_gateway_config::GatewayConfig::from_json(&d.1).ok())
        .or_else(|| {
            live_doc
                .as_ref()
                .and_then(|b| ployrix_gateway_config::GatewayConfig::from_json(b).ok())
        });
    let host = (!a.no_host).then(|| {
        let mut dirs: Vec<(String, PathBuf)> = Vec::new();
        let state = a.state_dir.clone().or_else(|| {
            let d = PathBuf::from("/var/lib/ployrix-gateway");
            d.is_dir().then_some(d)
        });
        if let Some(s) = state {
            dirs.push(("state directory".into(), s));
        }
        dirs.extend(access_log_dir(Path::new("/")));
        if let Some(c) = &examined {
            if let Some(acme) = &c.acme {
                dirs.push(("ACME storage".into(), acme.storage_dir.clone()));
            }
            if let Some(d) = c.cache.as_ref().and_then(|c| c.disk.as_ref()) {
                dirs.push(("disk cache".into(), d.path.clone()));
            }
        }
        host::HostFacts::collect(&dirs)
    });
    let roots: Vec<CertificateDer<'static>> = match &a.ca_bundle {
        Some(p) => CertificateDer::pem_slice_iter(&read_bounded(p)?)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", p.display()))?,
        None => Vec::new(),
    };
    let defaults = probe::Ports::default();
    let client = probe::Client::new(
        probe::Limits::default(),
        probe::Ports {
            http: a.http_port.unwrap_or(defaults.http),
            https: a.https_port.unwrap_or(defaults.https),
        },
        &roots,
    );
    let fix_doc: Option<serde_json::Value> = if a.fix {
        let bytes = document
            .as_ref()
            .map(|d| d.1.as_slice())
            .or(live_doc.as_deref());
        bytes.and_then(|b| serde_json::from_slice(b).ok())
    } else {
        None
    };
    let inputs = Inputs {
        document,
        live: live_data,
        live_document: live_doc,
        host,
        domains: a.domains.clone(),
        probe_upstreams: a.probe_upstreams,
        area: a.area,
    };
    let mut report = ployrix_gateway_doctor::run(
        inputs,
        client,
        net::SystemResolver::default(),
        a.allow_private,
    )
    .await;
    if a.fix {
        let doc = fix_doc.ok_or("--fix --dry-run: the document could not be read as JSON")?;
        report.fix = Some(ployrix_gateway_doctor::fix::plan(&doc, &report.findings));
    }
    Ok((report, a.json, a.verbose))
}

/// Runs `doctor` with the arguments after the word `doctor`; returns the
/// process exit status.
pub fn main(args: &[String]) -> u8 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return 0;
    }
    // (Looked for in what was typed: with a wrong option nothing is parsed.)
    let json = args.iter().any(|a| a == "--json");
    let failed = |error: &str, more: &str| {
        if json {
            let answer = serde_json::json!({"ok": false, "error": error, "exit": EXIT_ERROR});
            println!("{}", json_line(&answer));
        } else {
            eprintln!("error: {error}{more}");
        }
        EXIT_ERROR
    };
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => return failed(&e, &format!("\n\n{USAGE}")),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return failed(&e.to_string(), ""),
    };
    match rt.block_on(run_args(a)) {
        Ok((report, json, verbose)) => {
            if json {
                println!("{}", render::json(&report));
            } else {
                print!("{}", render::table(&report, verbose));
                if let Some(p) = &report.fix {
                    print!(
                        "\nProposed changes (dry run):\n{}",
                        ployrix_gateway_doctor::fix::render(p)
                    );
                }
            }
            report.exit_code()
        }
        Err(e) => failed(&e, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The log grows with every request, and may be on a disk of its own.
    #[test]
    fn the_disk_of_an_installed_gateways_log_is_looked_at() {
        let root = std::env::temp_dir().join(format!("pgw-doctor-log-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("folder");
        assert_eq!(access_log_dir(&root), None, "not installed here");
        let dir = root.join("var/log/ployrix-gateway");
        std::fs::create_dir_all(&dir).expect("folder");
        assert_eq!(access_log_dir(&root), Some(("access log".to_owned(), dir)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn arguments_are_checked() {
        assert!(parse(&args(&[])).is_err(), "something to examine");
        assert!(parse(&args(&["--config", "x.json"])).is_ok());
        assert!(parse(&args(&["--domain", "https://example.com/"])).is_err());
        assert!(
            parse(&args(&["--domain", "Example.COM."]))
                .expect("ok")
                .domains
                == ["example.com"]
        );
        let e = parse(&args(&["--config", "x", "--fix"])).expect_err("no apply");
        assert!(e.contains("--dry-run"), "{e}");
        assert!(parse(&args(&["--config", "x", "--fix", "--dry-run"])).is_ok());
        assert!(
            parse(&args(&["--domain", "a.example", "--fix", "--dry-run"])).is_err(),
            "needs a document"
        );
        assert!(parse(&args(&["--gateway-admin", "127.0.0.1:1", "--config", "x"])).is_err());
        assert!(parse(&args(&["--config", "x", "--bogus"])).is_err());
        for (given, says) in [
            ("--gateway-token=s3cret", "unknown option --gateway-token=…"),
            ("-token=s3cret", "unknown option -token=…"),
            ("--config=s3cret", "as in `--config <value>`"),
            ("--json=s3cret", "--json takes no value"),
            ("--fix=s3cret", "--fix takes no value"),
            ("https://me:s3cret@a.example", "https://***@a.example"),
        ] {
            let e = parse(&args(&[given])).expect_err(given);
            assert!(e.contains(says) && !e.contains("s3cret"), "{e}");
        }
        let many: Vec<String> = (0..21)
            .flat_map(|i| ["--domain".to_owned(), format!("d{i}.example")])
            .collect();
        assert!(parse(&many).is_err());
    }
}
