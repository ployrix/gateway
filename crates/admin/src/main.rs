//! `ployrix-gateway-admin`: the admin panel and management API of a
//! standalone Ployrix Gateway, and local recovery commands.
//!
//! Recovery commands need read and write access to the data directory (the
//! service account or root): that access already allows everything, so it
//! is the proof of authority (THREAT_MODEL A13). They never take a password
//! on the command line; they print a one-time link instead.

use ployrix_gateway_admin::backup;
use ployrix_gateway_admin::gateway::{Endpoint, GatewayApi};
use ployrix_gateway_admin::rbac::Role;
use ployrix_gateway_admin::store::Store;
use ployrix_gateway_admin::web::{self, Panel, State, parse_net};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
ployrix-gateway-admin — admin panel and management API of Ployrix Gateway

USAGE:
  ployrix-gateway-admin serve [OPTIONS]
  ployrix-gateway-admin user list
  ployrix-gateway-admin user create <email> --role <owner|administrator|operator|viewer>
  ployrix-gateway-admin user reset-password <email>
  ployrix-gateway-admin user reset-2fa <email>
  ployrix-gateway-admin user revoke-sessions <email>
  ployrix-gateway-admin user disable <email>   (sessions ended, API tokens revoked)
  ployrix-gateway-admin user enable <email>
  ployrix-gateway-admin user remove <email> [--yes]
                              asks to type the address; --yes when not on a terminal
  ployrix-gateway-admin backup create|list
  ployrix-gateway-admin backup verify <file>
  ployrix-gateway-admin backup restore <file>   (stop the panel first)
  ployrix-gateway-admin node add <name> --address <addr:port|unix:/path> --gateway-token-file <f>
  ployrix-gateway-admin node remove <name>             (a remote node's certificate is revoked)
  ployrix-gateway-admin node invite <name> --address <host:port>
                                                      a single-use code for a remote node (30 min)
  ployrix-gateway-admin node enroll --panel <https://url> [--invite-file <f>] [--dir <d>] [--panel-ca <pem>]
      (the invite code is read from standard input, or from --invite-file; never an argument)
                                                      on the remote node: key, certificate, token
  ployrix-gateway-admin node renew [--dir <d>] [--panel-ca <pem>]
                                                      on the remote node: new key and certificate
                              further gateways fed with each applied version (local:
                              loopback or Unix socket; remote: invite, enroll, mutual TLS;
                              `node list|sync` over the API)
  ployrix-gateway-admin status | config … | route list | domain add … | app setup …
                       | container list | certificate list|renew … | cache purge …
                                 management over the API with a token (`config --help`)
  ployrix-gateway-admin gateway check  --gateway-admin .. --gateway-token-file ..
                              can this account reach the gateway's admin API?
  ployrix-gateway-admin doctor [--config ..] [--gateway-token-file ..] [--domain ..]
                              read-only diagnostics; `doctor --help` lists its options

COMMON:
  --data-dir <dir>            accounts, key and history [/var/lib/ployrix-gateway-admin]

SERVE:
  --listen <addr:port>        panel and API [127.0.0.1:9443]
  --public-url <url>          address users open, e.g. https://admin.example.com
                              [http://<listen>]; reset links use it
  --gateway-admin <addr:port|unix:/path> the gateway's admin API (loopback or socket) [127.0.0.1:9901]
  --gateway-token-file <file> the gateway's admin token
  --tls-cert <pem> --tls-key <pem>
                              serve HTTPS; required unless --listen is loopback
  --allow <ip[/bits]>         only these clients (repeatable)
  --trusted-proxy <ip>        believe X-Forwarded-For from this proxy (repeatable)
  --listen off                no TCP listener (with --root-socket: a server managed on itself)
  --root-socket <path>        a Unix socket (0600) where root, as the kernel reports the
                              peer, manages without a token, as the terminal account
  --no-web                    serve the management API only, not the web panel
                              (a server managed with `ployrix-gateway manage`)
  --proxy-socket <path>       also listen on this Unix socket for the gateway
                              (made 0660; its X-Forwarded-For is believed)
  --breached-passwords <url|off>
                              refuse passwords found in data breaches; only the
                              first 5 hex digits of their SHA-1 are sent
                              [https://api.pwnedpasswords.com/range/]
  --geoip-dir <dir>           where automatic country database updates keep their files:
                              absolute, readable by the gateway's account, writable by
                              the panel's (set by ployrix-gateway-installer); without
                              it the updates are not offered
  --waf-admin-socket <path>   manage the web application firewall:
                              the WAF container's Caddy admin socket, in a
                              directory shared with it; Unix socket only
  --waf-log <file>            the WAF's JSON log, for recent events
  --waf-bind <ip>             the address the WAF's listeners bind in its
                              container [127.0.0.1]; with host networking keep
                              it on loopback
  --waf-trusted-proxy <ip[/bits]>
                              the gateway's address as the WAF sees it: the
                              only peer the WAF serves sites to and whose
                              X-Real-IP it believes (repeatable; required with
                              --waf-admin-socket)
  --host-dir <dir>            with --host-status and --installation: updates
  --host-status <file>        and host settings through the installer's host
  --installation <file>       service (set by ployrix-gateway-installer)
  --browse-root <dir>         a folder the document-root pickers may list
                              (repeatable; names only, never file contents;
                              links, hidden and secret-looking names are not
                              shown; system folders are refused)
  --sites-dir <dir>           a folder of its own for static sites uploaded
                              in the panel (.tar.gz, .tar, .zip); releases are
                              unpacked there and routes serve them as static
                              roots (never PHP); the gateway's account must
                              be able to read it

Created accounts and reset passwords get a one-time link (15 minutes) to
set the password in the panel; the panel asks for a second factor at the
first sign-in.

Backups are sealed with admin.key in the data directory and cannot be
opened without it: keep a copy of that file somewhere safe and apart.";

struct Opts {
    data_dir: PathBuf,
    listen: SocketAddr,
    /// `--listen off`: no TCP listener.
    no_listen: bool,
    root_socket: Option<PathBuf>,
    public_url: Option<String>,
    gateway_admin: Endpoint,
    gateway_token_file: Option<PathBuf>,
    /// `node add --address`.
    node_address: Option<String>,
    /// `node enroll --panel`, `--invite-file`, `--panel-ca`, `--dir`.
    node_panel: Option<String>,
    node_invite_file: Option<PathBuf>,
    node_panel_ca: Option<PathBuf>,
    node_dir: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    allow: Vec<(IpAddr, u8)>,
    trusted: Vec<IpAddr>,
    proxy_socket: Option<PathBuf>,
    breached: String,
    geoip_dir: Option<PathBuf>,
    host_dir: Option<PathBuf>,
    host_status: Option<PathBuf>,
    installation: Option<PathBuf>,
    waf_socket: Option<PathBuf>,
    waf_log: Option<PathBuf>,
    waf_bind: IpAddr,
    waf_trusted: Vec<(IpAddr, u8)>,
    role: Option<Role>,
    browse_roots: Vec<PathBuf>,
    sites_dir: Option<PathBuf>,
    no_web: bool,
    /// `user remove --yes`: no question asked.
    yes: bool,
    rest: Vec<String>,
}

/// The terminal-mode account has no password, second factor or token
/// anyone uses: root reaches it through its socket.
fn terminal_untouched(email: &str) -> Result<(), String> {
    if ployrix_gateway_admin::accounts::is_terminal_account(email) {
        return Err(format!(
            "{email} is used only through root's socket on this server (`sudo ployrix-gateway manage`); run `ployrix-gateway-installer repair` if that fails"
        ));
    }
    Ok(())
}

/// `user remove` goes ahead with `--yes`, or once the address is typed
/// again on a terminal; with neither (a script, a pipe) it is refused, so
/// the account is never removed by a stray line on standard input.
fn confirm_remove(
    email: &str,
    yes: bool,
    tty: bool,
    input: &mut impl std::io::BufRead,
) -> Result<(), String> {
    use std::io::{BufRead as _, Read as _, Write as _};
    if yes {
        return Ok(());
    }
    if !tty {
        return Err(format!(
            "removing {email} cannot be undone; standard input is not a terminal, so add --yes"
        ));
    }
    eprint!("Removing {email} cannot be undone. Type the address to confirm: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    input
        .take(1024)
        .read_line(&mut line)
        .map_err(|e| format!("reading the confirmation: {e}"))?;
    if line.trim() == email {
        Ok(())
    } else {
        Err(format!("not confirmed; {email} is kept"))
    }
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        data_dir: PathBuf::from("/var/lib/ployrix-gateway-admin"),
        listen: SocketAddr::from(([127, 0, 0, 1], 9443)),
        no_listen: false,
        root_socket: None,
        public_url: None,
        gateway_admin: Endpoint::Tcp(SocketAddr::from(([127, 0, 0, 1], 9901))),
        gateway_token_file: None,
        node_address: None,
        node_panel: None,
        node_invite_file: None,
        node_panel_ca: None,
        node_dir: None,
        tls_cert: None,
        tls_key: None,
        allow: Vec::new(),
        trusted: Vec::new(),
        proxy_socket: None,
        breached: ployrix_gateway_admin::breached::DEFAULT_URL.to_owned(),
        geoip_dir: None,
        host_dir: None,
        host_status: None,
        installation: None,
        waf_socket: None,
        waf_log: None,
        waf_bind: IpAddr::from([127, 0, 0, 1]),
        waf_trusted: Vec::new(),
        role: None,
        browse_roots: Vec::new(),
        sites_dir: None,
        no_web: false,
        yes: false,
        rest: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a.as_str() {
            "--data-dir" => o.data_dir = PathBuf::from(val(a)?),
            "--listen" => {
                let v = val(a)?;
                if v == "off" {
                    o.no_listen = true;
                } else {
                    o.no_listen = false;
                    o.listen = v
                        .parse()
                        .map_err(|_| "--listen: use addr:port or off".to_owned())?;
                }
            }
            "--root-socket" => {
                let p = PathBuf::from(val(a)?);
                if !p.is_absolute() {
                    return Err("--root-socket: an absolute path".into());
                }
                o.root_socket = Some(p);
            }
            "--public-url" => o.public_url = Some(val(a)?),
            "--gateway-admin" => {
                o.gateway_admin =
                    Endpoint::parse(&val(a)?).map_err(|e| format!("--gateway-admin {e}"))?;
            }
            "--gateway-token-file" => o.gateway_token_file = Some(PathBuf::from(val(a)?)),
            "--address" => o.node_address = Some(val(a)?),
            "--panel" => o.node_panel = Some(val(a)?),
            // The code would show in the process list and shell history.
            "--invite" => {
                return Err(
                    "--invite <code> is not taken: the code would show in the process list. Run the command without it and paste the code when asked, or give --invite-file <file>".into(),
                );
            }
            "--invite-file" => o.node_invite_file = Some(PathBuf::from(val(a)?)),
            "--panel-ca" => o.node_panel_ca = Some(PathBuf::from(val(a)?)),
            "--dir" => o.node_dir = Some(PathBuf::from(val(a)?)),
            "--tls-cert" => o.tls_cert = Some(PathBuf::from(val(a)?)),
            "--tls-key" => o.tls_key = Some(PathBuf::from(val(a)?)),
            "--allow" => o.allow.push(parse_net(&val(a)?)?),
            "--no-web" => o.no_web = true,
            "--proxy-socket" => {
                let p = PathBuf::from(val(a)?);
                if !p.is_absolute() {
                    return Err("--proxy-socket: an absolute path".into());
                }
                o.proxy_socket = Some(p);
            }
            "--breached-passwords" => {
                let v = val(a)?;
                ployrix_gateway_admin::breached::Breach::new(&v)?;
                o.breached = v;
            }
            "--geoip-dir" => {
                let p = PathBuf::from(val(a)?);
                if !p.is_absolute() {
                    return Err("--geoip-dir: an absolute path".into());
                }
                o.geoip_dir = Some(p);
            }
            "--waf-admin-socket" => {
                let p = PathBuf::from(val(a)?);
                if !p.is_absolute() {
                    return Err("--waf-admin-socket: an absolute path".into());
                }
                o.waf_socket = Some(p);
            }
            "--waf-log" => {
                let p = PathBuf::from(val(a)?);
                if !p.is_absolute() {
                    return Err("--waf-log: an absolute path".into());
                }
                o.waf_log = Some(p);
            }
            "--waf-bind" => {
                o.waf_bind = val(a)?
                    .parse()
                    .map_err(|_| "--waf-bind: an address".to_owned())?;
            }
            "--waf-trusted-proxy" => o.waf_trusted.push(parse_net(&val(a)?)?),
            "--host-dir" => o.host_dir = Some(PathBuf::from(val(a)?)),
            "--browse-root" => {
                o.browse_roots
                    .push(ployrix_gateway_admin::browse::root(&PathBuf::from(val(
                        a,
                    )?))?)
            }
            "--sites-dir" => o.sites_dir = Some(PathBuf::from(val(a)?)),
            "--host-status" => o.host_status = Some(PathBuf::from(val(a)?)),
            "--installation" => o.installation = Some(PathBuf::from(val(a)?)),
            "--trusted-proxy" => {
                o.trusted.push(
                    val(a)?
                        .parse()
                        .map_err(|_| "--trusted-proxy: an address".to_owned())?,
                );
            }
            "--role" => {
                let r = val(a)?;
                o.role = Some(Role::parse(&r).ok_or_else(|| format!("unknown role {r}"))?);
            }
            "--yes" => o.yes = true,
            s if s.split('=').next() == Some("--password") => {
                return Err("passwords are never given on the command line; a one-time link is printed instead".into());
            }
            s if s.starts_with("--") => {
                return Err(ployrix_gateway_admin::client::unknown_word(s, |option| {
                    parse(&[option.to_owned()])
                }));
            }
            s => o.rest.push(s.to_owned()),
        }
    }
    Ok(o)
}

/// The WAF control's options from the `--waf-*` flags (`None`: no WAF is
/// managed). The WAF serves sites only to the trusted proxies, so a managed
/// WAF needs at least one.
fn waf_options(o: &Opts) -> Result<Option<ployrix_gateway_admin::waf::WafOptions>, String> {
    match (&o.waf_socket, &o.waf_log, o.waf_trusted.is_empty()) {
        (Some(_), _, true) => Err(
            "--waf-admin-socket needs --waf-trusted-proxy: the gateway's address as the WAF sees it (127.0.0.1 with host networking); the WAF serves sites to no one else"
                .into(),
        ),
        (Some(socket), log, false) => Ok(Some(ployrix_gateway_admin::waf::WafOptions {
            socket: socket.clone(),
            log: log.clone(),
            bind: o.waf_bind,
            trusted_proxies: o.waf_trusted.clone(),
        })),
        (None, None, true) => Ok(None),
        (None, _, _) => Err("--waf-log and --waf-trusted-proxy need --waf-admin-socket".into()),
    }
}

fn tls(cert: &Path, key: &Path) -> Result<rustls::ServerConfig, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    #[allow(deprecated)] // ring has no post-quantum groups; browsers fall back
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate: {e}"))
}

/// Whether an `http://` address is this machine's own: a loopback address or
/// a `localhost` name, which browsers treat as one.
fn names_this_machine(url: &str) -> bool {
    let Some(host) = url
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_ascii_lowercase))
    else {
        return false;
    };
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    ip.parse::<std::net::IpAddr>().map_or_else(
        |_| host == "localhost" || host.ends_with(".localhost"),
        |ip| ip.is_loopback(),
    )
}

async fn serve(o: Opts) -> Result<(), String> {
    let token_file = o
        .gateway_token_file
        .clone()
        .ok_or("--gateway-token-file is required (the gateway's admin token)")?;
    let protected = ployrix_gateway_admin::guard::Protected::new(&o.data_dir, &token_file);
    if let Some(r) = o.browse_roots.iter().find(|r| protected.refuses_root(r)) {
        return Err(format!(
            "--browse-root {}: overlaps a protected place (system folders, the panel's data or the gateway token's folder); give the folder holding the sites",
            r.display()
        ));
    }
    let mut gateway = GatewayApi::new(o.gateway_admin.clone(), token_file)?;
    if let Some(opts) = waf_options(&o)? {
        gateway = gateway.with_waf(Arc::new(ployrix_gateway_admin::waf::WafControl::new(opts)?));
    }
    let secure = o.tls_cert.is_some();
    // `--listen off`: nothing reachable over the network.
    let local = o.no_listen || o.listen.ip().is_loopback();
    if o.no_listen && o.root_socket.is_none() && o.proxy_socket.is_none() {
        return Err("--listen off needs --root-socket or --proxy-socket".into());
    }
    if !local && !secure {
        return Err(format!(
            "--listen {}: off loopback the panel is served over HTTPS only; give --tls-cert and --tls-key (or listen on 127.0.0.1 behind the gateway or an SSH tunnel)",
            o.listen
        ));
    }
    let tls = match (&o.tls_cert, &o.tls_key) {
        (Some(c), Some(k)) => Some(tls(c, k)?),
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    let public_url = o
        .public_url
        .clone()
        .unwrap_or_else(|| format!("{}://{}", if secure { "https" } else { "http" }, o.listen));
    // The origin in lowercase: browsers send it so in `Origin`, which
    // sign-in compares with it.
    let public_url = ployrix_gateway_admin::web::lowercase_origin(public_url.trim_end_matches('/'));
    if !(public_url.starts_with("https://") || public_url.starts_with("http://")) {
        return Err("--public-url must start with https:// or http://".into());
    }
    // Also behind the gateway on this machine: with http:// the session
    // cookie is not `Secure` and sign-in crosses the network in the clear.
    if public_url.starts_with("http://") && !(local && names_this_machine(&public_url)) {
        return Err(
            "--public-url must be https:// when the panel is reachable from the network; http:// is for this machine only (localhost, 127.0.0.1, [::1])".into(),
        );
    }
    // Before anything is changed: a second panel on this folder leaves it,
    // and the sites being uploaded, as they are.
    let lock = ployrix_gateway_admin::store::lock(&o.data_dir).map_err(|e| e.to_string())?;
    let sites = match &o.sites_dir {
        None => None,
        Some(d) => {
            // Before it is opened: opening tidies up what is in it, modes
            // and groups included. (`open` takes the real path only.)
            if protected.refuses_root(d) {
                return Err(format!(
                    "--sites-dir {}: overlaps a protected place (system folders, the panel's data or the gateway token's folder); give a folder of its own, such as /srv/ployrix-sites",
                    d.display()
                ));
            }
            Some(Arc::new(ployrix_gateway_admin::sites::Sites::open(d)?))
        }
    };
    let store = Store::open(&o.data_dir).await.map_err(|e| e.to_string())?;
    if let Some((version, author, place)) =
        ployrix_gateway_admin::versions::stored_by_position(&store)
            .await
            .map_err(|e| e.to_string())?
    {
        tracing::warn!(
            version,
            author,
            place,
            "the current configuration holds a value written by position, which earlier releases did not check against the rules for accounts that are not owners: look at it and write it by name"
        );
    }
    if o.root_socket.is_some() {
        // The account requests on root's socket act as.
        store
            .ensure_terminal_account()
            .await
            .map_err(|e| e.to_string())?;
    }
    store
        .set_setting("public_url", &public_url)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(path) = ployrix_gateway_admin::setup_token_issue(&store)
        .await
        .map_err(|e| e.to_string())?
    {
        tracing::warn!(
            file = %path.display(),
            "no account exists yet: open the panel and create the first owner with the setup token in this file"
        );
    }
    let state = Arc::new(State {
        store,
        gateway,
        panel: Panel {
            public_url: public_url.clone(),
            allow: o.allow,
            trusted_proxies: o.trusted,
            proxy_socket: o.proxy_socket,
            browse_roots: o.browse_roots,
            sites,
            root_socket: o
                .root_socket
                .clone()
                .map(|path| web::RootSocket { path, uid: 0 }),
            tcp: !o.no_listen,
            own_ports: (!o.no_listen)
                .then(|| o.listen.port())
                .into_iter()
                .chain(match &o.gateway_admin {
                    Endpoint::Tcp(a) => Some(a.port()),
                    _ => None,
                })
                .collect(),
            web: !o.no_web,
        },
        assets: if o.no_web { None } else { web::embedded() },
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new(&public_url),
        breach: ployrix_gateway_admin::breached::Breach::new(&o.breached)?,
        previews: Default::default(),
        geoip: match o.geoip_dir {
            Some(d) => ployrix_gateway_admin::geoip::Updater::new(d)?,
            None => ployrix_gateway_admin::geoip::Updater::off(),
        },
        host: match (o.host_dir, o.host_status, o.installation) {
            (None, None, None) => None,
            (Some(d), Some(s), Some(i)) => Some(Arc::new(
                ployrix_gateway_admin::web::system::HostOps::new(d, s, i)?,
            )),
            _ => {
                return Err("--host-dir, --host-status and --installation go together".into());
            }
        },
        resolver: Default::default(),
        watching: Default::default(),
    });
    let listen = if o.no_listen {
        "off".to_owned()
    } else {
        o.listen.to_string()
    };
    let root_socket = o
        .root_socket
        .as_deref()
        .map_or_else(|| "off".to_owned(), |p| p.display().to_string());
    tracing::info!(%listen, %root_socket, url = %public_url, gateway = %o.gateway_admin,
        breached_passwords = %state.breach.describe(), "admin panel");
    let backups = state.clone();
    actix_web::rt::spawn(async move { backup::schedule(&backups.store).await });
    let pruning = state.clone();
    actix_web::rt::spawn(async move {
        ployrix_gateway_admin::accounts::prune_schedule(&pruning.store).await
    });
    let geoip = state.clone();
    actix_web::rt::spawn(async move { ployrix_gateway_admin::geoip::schedule(geoip).await });
    let waf = state.clone();
    actix_web::rt::spawn(async move { ployrix_gateway_admin::waf::schedule(waf).await });
    let nodes = state.clone();
    actix_web::rt::spawn(async move { ployrix_gateway_admin::nodes::schedule(&nodes.store).await });
    let usage = state.clone();
    actix_web::rt::spawn(async move { ployrix_gateway_admin::shared_usage::schedule(usage).await });
    let alerts = state.clone();
    actix_web::rt::spawn(async move { ployrix_gateway_admin::alerts::schedule(alerts).await });
    let imports = state.clone();
    actix_web::rt::spawn(async move {
        ployrix_gateway_admin::certs::prune_schedule(&imports.store, &imports.gateway).await
    });
    let listen = (!o.no_listen).then_some(o.listen);
    let database = state.store.pool.clone();
    let r = web::server_on(state, listen, tls)
        .map_err(|e| match listen {
            Some(l) => format!("--listen {l}: {e}"),
            None => e.to_string(),
        })?
        .await
        .map_err(|e| e.to_string());
    // Closed, not only dropped: SQLite then moves its log into the
    // database, and what a stopped panel leaves is one whole file for
    // whoever copies it. Something that still uses it does not keep the
    // panel from stopping: the log is then taken in at the next start.
    if tokio::time::timeout(CLOSE_WITHIN, database.close())
        .await
        .is_err()
    {
        tracing::warn!("the database was still in use when the panel stopped");
    }
    drop(lock);
    r
}

/// How long the panel waits at its stop for its database to be closed.
const CLOSE_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

async fn backup_cmd(o: Opts) -> Result<(), String> {
    let file = o.rest.get(2).map(PathBuf::from);
    match o.rest.get(1).map(String::as_str) {
        Some("create") => {
            let store = Store::open(&o.data_dir).await.map_err(e)?;
            let (_, keep) = store.backup_policy().await.map_err(e)?;
            let b = store.backup_create(keep).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "backup.created",
                    &b.name,
                    serde_json::json!({}),
                    "",
                )
                .await
                .map_err(e)?;
            store.pool.close().await;
            println!("{}", store.dir().join(backup::DIR).join(&b.name).display());
        }
        Some("list") => {
            let store = Store::open(&o.data_dir).await.map_err(e)?;
            for b in store.backups().map_err(e)? {
                println!("{:<44} {:>12} bytes  {}", b.name, b.bytes, b.created_at);
            }
            store.pool.close().await;
        }
        Some("verify") => {
            let f = file.ok_or("give the backup file")?;
            let s = backup::verify(&o.data_dir, &f).await.map_err(e)?;
            println!(
                "{} is sound: {} accounts ({} owners), {} configuration versions, {} audit entries, schema {}",
                f.display(),
                s.users,
                s.owners,
                s.config_versions,
                s.audit_entries,
                s.schema_version
            );
        }
        Some("restore") => {
            let f = file.ok_or("give the backup file")?;
            let (s, kept) = backup::restore(&o.data_dir, &f).await.map_err(e)?;
            println!(
                "Restored {}: {} accounts, {} configuration versions. All sessions ended.",
                f.display(),
                s.users,
                s.config_versions
            );
            if kept.exists() {
                println!("The previous database is kept as {}.", kept.display());
            } else {
                let before = backup::kept_names(&o.data_dir);
                if !before.is_empty() {
                    println!(
                        "There was no database to replace. Restores have kept these in {}: {}.",
                        o.data_dir.display(),
                        before.join(", ")
                    );
                }
            }
            println!(
                "Start the panel, sign in, and apply the configuration version you want from History."
            );
        }
        _ => return Err(USAGE.into()),
    }
    keep_owner(&o.data_dir)
}

fn e(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A Unix time as an HTTP date (UTC).
fn when(t: i64) -> String {
    httpdate::fmt_http_date(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(t).unwrap_or(0)),
    )
}

/// The invite code, from a file or from standard input (asked for when it
/// is a terminal), never from the arguments.
fn read_invite(file: Option<&std::path::Path>) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Read, Write};
    let mut line = String::new();
    match file {
        Some(f) => {
            let meta = std::fs::metadata(f).map_err(|e| format!("{}: {e}", f.display()))?;
            if !meta.is_file() || meta.len() > 1024 {
                return Err(format!("{}: not a small regular file", f.display()));
            }
            line = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        None => {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                eprint!("Invite code (from `node invite` on the panel): ");
                let _ = std::io::stderr().flush();
            }
            stdin
                .lock()
                .take(1024)
                .read_line(&mut line)
                .map_err(|e| format!("reading the invite code: {e}"))?;
        }
    }
    let code = line.trim().to_owned();
    if code.is_empty() {
        return Err("no invite code was given (from `node invite` on the panel)".into());
    }
    Ok(code)
}

/// `node add <name> --address <addr|unix:/path> --gateway-token-file <f>`,
/// `node remove <name>`: on this host's data directory. The node is checked
/// before it is added: its admin API must answer with that token.
/// The node's token file as stored: absolute (a relative path is made
/// absolute from the working folder and must exist), so the panel, which
/// may run in another folder, reads and protects the same file.
fn token_file_path(given: &Path) -> Result<String, String> {
    let p = if given.is_absolute() {
        given.to_path_buf()
    } else {
        std::fs::canonicalize(given)
            .map_err(|e| format!("--gateway-token-file {}: {e}", given.display()))?
    };
    p.to_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "the token file's path is not UTF-8".to_owned())
}

async fn node_cmd(o: Opts) -> Result<(), String> {
    use ployrix_gateway_admin::nodes;
    // On a remote node's host: no panel data directory is involved.
    let dir = o
        .node_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("/etc/ployrix-gateway/node"));
    match o.rest.get(1).map(String::as_str) {
        Some("enroll") => {
            let panel = o
                .node_panel
                .as_deref()
                .ok_or("give --panel <https://panel-url>")?;
            let invite = read_invite(o.node_invite_file.as_deref())?;
            let r = ployrix_gateway_admin::enroll::enroll(
                panel,
                &invite,
                &dir,
                o.node_panel_ca.as_deref(),
            )
            .await?;
            println!(
                "Enrolled node {} (certificate valid until {}). Start or restart ployrix-gateway with:\n  --admin <private-address>:9901 {}\nRenew before expiry with `ployrix-gateway-admin node renew --dir {}` (a timer every week is enough).",
                r.name,
                when(r.not_after),
                r.flags(),
                r.dir.display()
            );
            return Ok(());
        }
        Some("renew") => {
            let r = ployrix_gateway_admin::enroll::renew(&dir, o.node_panel_ca.as_deref()).await?;
            println!(
                "Renewed node {}: certificate valid until {}; the gateway uses it for new admin connections.",
                r.name,
                when(r.not_after)
            );
            return Ok(());
        }
        _ => {}
    }
    let store = Store::open(&o.data_dir).await.map_err(e)?;
    let name = o
        .rest
        .get(2)
        .map(String::as_str)
        .ok_or("give the node's name")?;
    nodes::check_name(name)?;
    match o.rest.get(1).map(String::as_str) {
        Some("add") => {
            let address = o
                .node_address
                .clone()
                .ok_or("give --address <addr:port|unix:/path>")?;
            let token = o
                .gateway_token_file
                .clone()
                .ok_or("give --gateway-token-file (the node's admin token)")?;
            let token = token_file_path(&token)?;
            let node = nodes::Node {
                name: name.to_owned(),
                address,
                kind: "local".into(),
                token_file: token,
                token_sealed: None,
                cert_serial: None,
                prev_serial: None,
                cert_not_after: None,
                added_at: 0,
            };
            let s = nodes::state(&store, &node, None).await;
            if !s.reachable {
                return Err(format!(
                    "node {name}: not added, its admin API did not answer: {}",
                    s.error.unwrap_or_default()
                ));
            }
            if !store
                .put_node(name, &node.address, &node.token_file)
                .await
                .map_err(e)?
            {
                return Err(format!(
                    "not added: a panel feeds at most {} nodes, or {name} is a remote node",
                    nodes::MAX_NODES
                ));
            }
            store
                .audit_best_effort(
                    "cli",
                    "nodes.add",
                    name,
                    serde_json::json!({"address": node.address}),
                    "",
                )
                .await;
            println!(
                "Added node {name} ({}); it gets the running version within {} seconds.",
                node.address,
                nodes::RECONCILE_EVERY.as_secs()
            );
        }
        Some("remove") => {
            if !store.delete_node(name).await.map_err(e)? {
                return Err(format!("no node {name}"));
            }
            store
                .audit_best_effort("cli", "nodes.remove", name, serde_json::json!({}), "")
                .await;
            println!(
                "Removed node {name}; the panel no longer accepts its certificate. It keeps serving its last configuration."
            );
        }
        Some("invite") => {
            let address = o
                .node_address
                .clone()
                .ok_or("give --address <host:port> (the node's admin API, a private address)")?;
            let (code, expires) = store.invite_node(name, &address, "cli").await.map_err(e)?;
            store
                .audit_best_effort(
                    "cli",
                    "nodes.invite",
                    name,
                    serde_json::json!({"address": address, "expires_at": expires}),
                    "",
                )
                .await;
            println!(
                "Invite for node {name} ({address}), valid until {}, single use:\n\n  {code}\n\nOn the node run:\n  ployrix-gateway-admin node enroll --panel <this panel's https URL>\nand paste the code when it asks for it.",
                when(expires)
            );
        }
        _ => {
            return Err(
                "node add|remove|invite <name> .. | node enroll --panel .. | node renew".into(),
            );
        }
    }
    Ok(())
}

async fn user(o: Opts) -> Result<(), String> {
    let store = Store::open(&o.data_dir).await.map_err(e)?;
    let cmd = o.rest.get(1).map(String::as_str);
    let email = o.rest.get(2).map(String::as_str);
    let url = store
        .setting("public_url")
        .await
        .map_err(e)?
        .unwrap_or_else(|| "<panel address>".into());
    let link = |token: String| format!("{url}/#/reset?token={token}");
    let find = async |email: Option<&str>| -> Result<_, String> {
        let email = email.ok_or("give the account's email address")?;
        store
            .user_by_email(email)
            .await
            .map_err(e)?
            .ok_or_else(|| format!("no account {email}"))
    };
    match cmd {
        Some("list") => {
            for u in store.users().await.map_err(e)? {
                println!(
                    "{:<40} {:<14} mfa={} {}",
                    u.email,
                    u.role.as_str(),
                    if u.mfa_enabled { "on " } else { "off" },
                    if u.disabled { "disabled" } else { "" }
                );
            }
        }
        Some("create") => {
            let email = email.ok_or("give the new account's email address")?;
            let role = o.role.ok_or("give --role")?;
            // A random password nobody knows; the link sets the real one.
            let placeholder = ployrix_security::random_token().map_err(e)?;
            let u = store
                .create_user(email, &placeholder, role)
                .await
                .map_err(e)?;
            let t = store.reset_create(u.id).await.map_err(e)?;
            ployrix_gateway_admin::setup_token_remove(&store);
            store.set_setting("setup_token_hash", "").await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.created",
                    &u.email,
                    serde_json::json!({"role": role}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "Created {} ({}). Open this link within 15 minutes to set the password:\n{}",
                u.email,
                role.as_str(),
                link(t)
            );
        }
        Some("reset-password") => {
            let u = find(email).await?;
            terminal_untouched(&u.email)?;
            let t = store.reset_create(u.id).await.map_err(e)?;
            let n = store.sessions_revoke(u.id, None).await.map_err(e)?;
            // At once, not only when the link is used: the command is run
            // because the account may be in other hands.
            let tokens = store.api_tokens_revoke(u.id).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "password.reset_link",
                    &u.email,
                    serde_json::json!({"sessions_ended": n, "tokens_revoked": tokens}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "{n} sessions ended, {tokens} API tokens revoked. Open this link within 15 minutes to set a new password (the second factor stays):\n{}",
                link(t)
            );
        }
        Some("reset-2fa") => {
            let u = find(email).await?;
            terminal_untouched(&u.email)?;
            store.mfa_reset(u.id).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.mfa_reset",
                    &u.email,
                    serde_json::json!({}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "Two-factor authentication of {} removed, its sessions ended and its API tokens revoked; it sets up a new one at the next sign-in.",
                u.email
            );
        }
        Some("revoke-sessions") => {
            let u = find(email).await?;
            let n = store.sessions_revoke(u.id, None).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.sessions_revoked",
                    &u.email,
                    serde_json::json!({"count": n}),
                    "",
                )
                .await
                .map_err(e)?;
            println!("{n} sessions of {} ended.", u.email);
        }
        Some("disable") => {
            let u = find(email).await?;
            terminal_untouched(&u.email)?;
            // Refused, changing nothing, when no enabled person's owner
            // would be left (as the panel's disable).
            store.set_disabled(u.id, true).await.map_err(e)?;
            let n = store.sessions_revoke(u.id, None).await.map_err(e)?;
            let tokens = store.api_tokens_revoke(u.id).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.disabled",
                    &u.email,
                    serde_json::json!({"sessions_ended": n, "tokens_revoked": tokens}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "{} disabled: it cannot sign in; {n} sessions ended, {tokens} API tokens revoked.",
                u.email
            );
        }
        Some("enable") => {
            let u = find(email).await?;
            terminal_untouched(&u.email)?;
            store.set_disabled(u.id, false).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.enabled",
                    &u.email,
                    serde_json::json!({}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "{} enabled. Its API tokens stay revoked; `user reset-password` sends a link if the password is not known.",
                u.email
            );
        }
        Some("remove") => {
            let u = find(email).await?;
            terminal_untouched(&u.email)?;
            {
                use std::io::IsTerminal;
                let stdin = std::io::stdin();
                let tty = stdin.is_terminal();
                confirm_remove(&u.email, o.yes, tty, &mut stdin.lock())?;
            }
            // Refused, removing nothing, for the last enabled person's
            // owner. Its sessions, API tokens, recovery codes and passkeys
            // go with the row (foreign keys with ON DELETE CASCADE).
            store.delete_user(u.id).await.map_err(e)?;
            store
                .audit(
                    "local-cli",
                    "user.deleted",
                    &u.email,
                    serde_json::json!({}),
                    "",
                )
                .await
                .map_err(e)?;
            println!(
                "{} removed, with its sessions, API tokens, recovery codes and passkeys.",
                u.email
            );
        }
        _ => return Err(USAGE.into()),
    }
    drop(store);
    keep_owner(&o.data_dir)
}

/// Run as root on a service's data directory, a command may have created
/// files (the database's journal) that the service could not open: give
/// every file and folder the directory's owner back.
///
/// The tree belongs to the service account, which may rename and link in
/// it while this runs, so nothing is reached by path: each entry is opened
/// from its parent's descriptor without following a link, and judged and
/// changed through that descriptor. Symbolic links and special files are
/// left alone. A file of another owner with a second name (a hard link) is
/// not changed and is reported: a command of this program never makes one.
#[cfg(unix)]
fn keep_owner(dir: &Path) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;

    // The directory itself is the operator's choice (it may be a link).
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let top = rustix::fs::open(dir, flags, Mode::empty())
        .map(std::fs::File::from)
        .map_err(|err| format!("{}: {err}", dir.display()))?;
    let owner = top
        .metadata()
        .map_err(|err| format!("{}: {err}", dir.display()))?;
    let mut linked = Vec::new();
    give_back(&top, dir, (owner.uid(), owner.gid()), 0, &mut linked)?;
    if linked.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "not given back to the directory's owner, because the file has more than one name (a hard link): {}. Look at how it got there before changing it by hand.",
            linked.join(", ")
        ))
    }
}

/// One folder of [`keep_owner`], through its descriptor `d` (`path` is for
/// messages only).
#[cfg(unix)]
fn give_back(
    d: &std::fs::File,
    path: &Path,
    (uid, gid): (u32, u32),
    depth: usize,
    linked: &mut Vec<String>,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, fchown};

    /// Deeper than any folder the panel makes; bounds the open descriptors.
    const MAX_DEPTH: usize = 64;
    let at = |p: &Path, err: &dyn std::fmt::Display| format!("{}: {err}", p.display());
    if depth > MAX_DEPTH {
        return Err(at(path, &"folders nested too deep to check their owner"));
    }
    let shared = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    for item in Dir::read_from(d).map_err(|err| at(path, &err))? {
        let item = item.map_err(|err| at(path, &err))?;
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let shown = path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        // What the name is now, without following it. It may be replaced a
        // moment later, so the descriptor opened below decides.
        let st = match rustix::fs::statat(d, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(err) => return Err(at(&shown, &err)),
        };
        let flags = match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => shared | OFlags::DIRECTORY,
            // NONBLOCK: a name swapped for a FIFO cannot hold the command.
            FileType::RegularFile => shared | OFlags::NONBLOCK | OFlags::NOCTTY,
            _ => continue,
        };
        let f = match rustix::fs::openat(d, name, flags, Mode::empty()) {
            Ok(f) => std::fs::File::from(f),
            // Gone, or swapped for a link or another kind in between: not
            // this command's to touch.
            Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => continue,
            Err(err) => return Err(at(&shown, &err)),
        };
        let m = f.metadata().map_err(|err| at(&shown, &err))?;
        if !(m.is_dir() || m.is_file()) {
            continue;
        }
        if m.uid() != uid || m.gid() != gid {
            if m.is_file() && m.nlink() > 1 {
                linked.push(shown.display().to_string());
                continue;
            }
            fchown(&f, Some(uid), Some(gid)).map_err(|err| at(&shown, &err))?;
        }
        if m.is_dir() {
            give_back(&f, &shown, (uid, gid), depth + 1, linked)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn keep_owner(_: &Path) -> Result<(), String> {
    Ok(())
}

/// Asks the gateway for its status with the panel's own settings and
/// prints the running configuration revision (nothing secret).
async fn gateway_check(o: Opts) -> Result<(), String> {
    let token_file = o
        .gateway_token_file
        .clone()
        .ok_or("--gateway-token-file is required (the gateway's admin token)")?;
    let api = GatewayApi::new(o.gateway_admin.clone(), token_file)?;
    let a = api.get("/status").await?;
    if !a.status.is_success() {
        return Err(format!("the gateway answered {}", a.status));
    }
    let v = a.json();
    let revision = v["revision"].as_str().unwrap_or("-");
    println!("gateway {} reachable; revision {revision}", o.gateway_admin);
    for u in v["upstreams"].as_array().into_iter().flatten() {
        for t in u["targets"].as_array().into_iter().flatten() {
            println!(
                "upstream {} {} {}",
                u["id"].as_str().unwrap_or("-"),
                t["address"].as_str().unwrap_or("-"),
                // `health` says more (a gateway before it has only `healthy`).
                match (t["health"].as_str(), t["healthy"] == true) {
                    (Some("unchecked"), _) => "unchecked (no health check)",
                    (Some("failing"), _) => "failing",
                    (_, true) => "healthy",
                    (_, false) => "down",
                }
            );
        }
    }
    Ok(())
}

/// Index of the first word that is not an option or an option's value
/// (the management options that take a value are known here).
fn first_word(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" | "--token-file" | "--ca-file" => i += 2,
            "--json" => i += 1,
            a if a.starts_with('-') => return None,
            _ => return Some(i),
        }
    }
    None
}

fn main() -> ExitCode {
    ployrix_gateway_config::cut_off::end_quietly();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Doctor has its own options and exit statuses (0/1/2/3 for CI) and
    // prints its report on stdout, so it is dispatched before the panel's
    // option parser and logging.
    if args.first().map(String::as_str) == Some("doctor") {
        return ExitCode::from(ployrix_gateway_admin::doctor::main(&args[1..]));
    }
    // Adding and removing nodes names files on this host: done here, on
    // the data directory, never over the API.
    let host_node = first_word(&args).is_some_and(|i| {
        args[i] == "node"
            && matches!(
                args.get(i + 1).map(String::as_str),
                Some("add" | "remove" | "invite" | "enroll" | "renew")
            )
    });
    // Management commands talk to a (possibly remote) panel with an API
    // token; they have their own options, JSON output and exit statuses.
    if !host_node
        && let Some(i) = first_word(&args)
        && ployrix_gateway_admin::cli::COMMANDS.contains(&args[i].as_str())
    {
        return ExitCode::from(ployrix_gateway_admin::cli::main(&args));
    }
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("ployrix-gateway-admin {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        // `user --help` has the lines about it, as every other command.
        let words: Vec<&str> = first_word(&args)
            .map(|i| args[i..].iter().map(String::as_str).collect())
            .unwrap_or_default();
        match words.first() {
            Some(&("user" | "backup" | "node")) => {
                println!("{}", ployrix_gateway_admin::cli::help_here(&words));
            }
            _ => println!("{USAGE}"),
        }
        return ExitCode::SUCCESS;
    }
    // A word that is no command is what is wrong, whatever follows it.
    let own = ["serve", "gateway", "user", "backup", "node"];
    if let Some(i) = first_word(&args).filter(|i| !own.contains(&args[*i].as_str())) {
        let words = args[i..].iter().take_while(|a| !a.starts_with('-'));
        let json = args.iter().find(|a| *a == "--json");
        let typed: Vec<String> = words.chain(json).cloned().collect();
        return ExitCode::from(ployrix_gateway_admin::cli::main(&typed));
    }
    // Colours only for a person at a terminal (not the journal, files or
    // `docker logs`), and not with NO_COLOR set.
    let colours = {
        use std::io::IsTerminal;
        std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(colours)
        .with_writer(|| ployrix_gateway_config::log_line::OneLine(std::io::stderr()))
        .init();
    let o = match parse(&args) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let result = match o.rest.first().map(String::as_str) {
        Some("serve") => actix_web::rt::System::new().block_on(serve(o)),
        Some("gateway") if o.rest.get(1).map(String::as_str) == Some("check") => {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(gateway_check(o)),
                Err(err) => Err(err.to_string()),
            }
        }
        Some("node") => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(node_cmd(o)),
            Err(err) => Err(err.to_string()),
        },
        Some(cmd @ ("user" | "backup")) => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) if cmd == "user" => rt.block_on(user(o)),
            Ok(rt) => rt.block_on(backup_cmd(o)),
            Err(err) => Err(err.to_string()),
        },
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn plain_http_is_for_addresses_of_this_machine() {
        for own in [
            "http://127.0.0.1:9443",
            "http://127.8.0.1",
            "http://[::1]:9443",
            "http://localhost",
            "http://Panel.LocalHost:9443",
        ] {
            assert!(names_this_machine(own), "{own}");
        }
        for other in [
            "http://panel.example.com",
            "http://192.168.1.4:9443",
            "http://[2001:db8::1]",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://localhost@panel.example.com",
            "http://",
        ] {
            assert!(!names_this_machine(other), "{other}");
        }
    }

    #[test]
    fn a_password_on_the_command_line_is_refused_and_not_repeated() {
        for given in [&["--password", "s3cret"][..], &["--password=s3cret"]] {
            let e = parse(&args(&[&["user", "add"], given].concat())).err();
            let e = e.expect("refused");
            assert!(e.contains("one-time link") && !e.contains("s3cret"), "{e}");
        }
        for (given, says) in [
            ("--gateway-token=s3cret", "unknown option --gateway-token=…"),
            ("--gateway-token-file=s3cret", "as in `--gateway-token-file"),
            ("--no-web=s3cret", "--no-web takes no value"),
            // The code of an invitation is not taken either way.
            ("--invite=s3cret", "--invite-file"),
        ] {
            let e = parse(&args(&["serve", given])).err().expect(given);
            assert!(e.contains(says) && !e.contains("s3cret"), "{e}");
        }
    }

    #[test]
    fn removing_an_account_needs_yes_or_the_address_typed_again() {
        let email = "a@example.com";
        let mut none: &[u8] = b"";
        confirm_remove(email, true, false, &mut none).expect("--yes");
        let e = confirm_remove(email, false, false, &mut &b"a@example.com\n"[..])
            .expect_err("not a terminal: a line on stdin is no answer");
        assert!(e.contains("--yes"), "{e}");
        confirm_remove(email, false, true, &mut &b"  a@example.com\n"[..]).expect("typed");
        for wrong in [&b"y\n"[..], b"yes\n", b"", b"b@example.com\n"] {
            let e = confirm_remove(email, false, true, &mut &wrong[..]).expect_err("refused");
            assert!(e.contains("is kept"), "{e}");
        }
        assert!(
            parse(&args(&["user", "remove", email, "--yes"]))
                .expect("parsed")
                .yes
        );
        assert!(
            !parse(&args(&["user", "remove", email]))
                .expect("parsed")
                .yes
        );
    }

    #[test]
    fn node_token_files_are_stored_absolute() {
        assert_eq!(
            token_file_path(Path::new("/etc/pgw/node-2.token")).as_deref(),
            Ok("/etc/pgw/node-2.token")
        );
        // Relative: resolved from the working folder (the crate's, here).
        let got = token_file_path(Path::new("Cargo.toml")).expect("exists");
        assert!(Path::new(&got).is_absolute(), "{got}");
        assert!(got.ends_with("/Cargo.toml"), "{got}");
        let e = token_file_path(Path::new("no-such-token")).expect_err("missing");
        assert!(e.contains("--gateway-token-file"), "{e}");
    }

    #[test]
    fn a_managed_waf_binds_loopback_and_needs_a_trusted_proxy() {
        let o = parse(&args(&[
            "serve",
            "--waf-admin-socket",
            "/run/ployrix-waf/admin.sock",
        ]))
        .expect("parsed");
        assert_eq!(
            o.waf_bind,
            IpAddr::from([127, 0, 0, 1]),
            "loopback by default"
        );
        let e = waf_options(&o).expect_err("refused");
        assert!(e.contains("--waf-trusted-proxy"), "{e}");

        let o = parse(&args(&[
            "serve",
            "--waf-admin-socket",
            "/run/ployrix-waf/admin.sock",
            "--waf-trusted-proxy",
            "127.0.0.1",
        ]))
        .expect("parsed");
        let w = waf_options(&o).expect("options").expect("managed");
        assert_eq!(w.bind, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(w.trusted_proxies, vec![(IpAddr::from([127, 0, 0, 1]), 32)]);

        let o = parse(&args(&["serve"])).expect("parsed");
        assert!(waf_options(&o).expect("options").is_none());
        let o = parse(&args(&["serve", "--waf-trusted-proxy", "127.0.0.1"])).expect("parsed");
        assert!(waf_options(&o).is_err(), "a proxy without a WAF to manage");
        let o = parse(&args(&["serve", "--waf-bind", "0.0.0.0"])).expect("parsed");
        assert_eq!(o.waf_bind, IpAddr::from([0, 0, 0, 0]), "explicit only");
    }

    #[test]
    fn the_web_panel_is_served_unless_turned_off() {
        assert!(!parse(&args(&["serve"])).expect("parsed").no_web);
        assert!(parse(&args(&["serve", "--no-web"])).expect("parsed").no_web);
        let o = parse(&args(&[
            "serve",
            "--listen",
            "off",
            "--root-socket",
            "/run/x/root.sock",
        ]))
        .expect("parsed");
        assert!(o.no_listen && o.root_socket.is_some());
        assert!(parse(&args(&["serve", "--root-socket", "root.sock"])).is_err());
    }
}

/// `keep_owner` on a tree whose owner plants links. The process is not
/// root here, so "another owner" is modelled with a second group of the
/// current user: the data directory has group A, the files outside it
/// group B, and `keep_owner` (which gives entries the directory's owner
/// AND group back) must never change anything outside the directory.
#[cfg(all(test, unix))]
mod keep_owner_tests {
    use super::keep_owner;
    use std::os::unix::fs::{MetadataExt, chown, lchown, symlink};
    use std::path::{Path, PathBuf};

    struct Lab {
        base: PathBuf,
        /// The service's data directory (group A).
        data: PathBuf,
        /// A tree outside it (group B): stands for `/etc`.
        outside: PathBuf,
        a: u32,
        b: u32,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn gid(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).expect("meta").gid()
    }

    /// `None` when the account has no second group to model another owner.
    fn lab(tag: &str) -> Option<Lab> {
        let mut r = [0u8; 6];
        getrandom::fill(&mut r).expect("random");
        let base = std::env::temp_dir().join(format!("pgw-owner-{tag}-{}", hex::encode(r)));
        let (data, outside) = (base.join("data"), base.join("outside"));
        std::fs::create_dir_all(&data).expect("data");
        std::fs::create_dir_all(&outside).expect("outside");
        let a = gid(&data);
        let out = std::process::Command::new("id").arg("-G").output().ok()?;
        let b = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter_map(|g| g.parse::<u32>().ok())
            .find(|g| *g != a && chown(&outside, None, Some(*g)).is_ok())?;
        for f in ["shadow", "passwd"] {
            let p = outside.join(f);
            std::fs::write(&p, f).expect("file");
            chown(&p, None, Some(b)).expect("group b");
        }
        std::fs::write(data.join("panel.db"), b"db").expect("db");
        chown(data.join("panel.db"), None, Some(a)).expect("group a");
        Some(Lab {
            base,
            data,
            outside,
            a,
            b,
        })
    }

    /// Links the directory's owner plants and leaves in place are not
    /// followed: a link is neither a file nor a folder to the walk.
    #[test]
    fn links_left_in_place_by_the_owner_are_not_followed() {
        let Some(l) = lab("static") else {
            eprintln!("skipped: the account has one group only");
            return;
        };
        symlink(l.outside.join("shadow"), l.data.join("file-link")).expect("link");
        symlink(&l.outside, l.data.join("dir-link")).expect("link");
        lchown(l.data.join("file-link"), None, Some(l.a)).expect("own link");
        lchown(l.data.join("dir-link"), None, Some(l.a)).expect("own link");
        keep_owner(&l.data).expect("walk");
        assert_eq!(gid(&l.outside.join("shadow")), l.b);
        assert_eq!(gid(&l.outside.join("passwd")), l.b);
        assert_eq!(gid(&l.outside), l.b);
    }

    /// A link whose own owner differs (as a file root created and the
    /// directory's owner then replaced would look when it was listed) is
    /// not resolved: the file it points at keeps its owner.
    #[test]
    fn the_ownership_change_never_goes_through_a_link() {
        let Some(l) = lab("follow") else {
            eprintln!("skipped: the account has one group only");
            return;
        };
        symlink(l.outside.join("shadow"), l.data.join("panel.db-journal")).expect("link");
        lchown(l.data.join("panel.db-journal"), None, Some(l.b)).expect("foreign link");
        keep_owner(&l.data).expect("walk");
        assert_eq!(
            gid(&l.outside.join("shadow")),
            l.b,
            "keep_owner({}) changed the group of {} (outside the directory) from {} to {} \
             through the link panel.db-journal; the link itself still has group {}",
            l.data.display(),
            l.outside.join("shadow").display(),
            l.b,
            l.a,
            gid(&l.data.join("panel.db-journal"))
        );
    }

    /// The directory's owner swaps a sub-directory for a link to another
    /// tree between the listing and the descent. Nothing outside the data
    /// directory may change.
    #[test]
    fn a_directory_swapped_for_a_link_during_the_walk_is_not_entered() {
        let Some(l) = lab("race") else {
            eprintln!("skipped: the account has one group only");
            return;
        };
        // What the directory's owner prepares: `d`, and other folders that
        // keep the walk busy between listing `d` and reading it.
        std::fs::create_dir(l.data.join("d")).expect("d");
        for i in 0..8 {
            let dir = l.data.join(format!("busy{i}"));
            std::fs::create_dir(&dir).expect("busy");
            for j in 0..150 {
                std::fs::write(dir.join(format!("f{j}")), b"").expect("f");
            }
        }
        let park = l.base.join("park");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let (d, park, target, stop) = (
                l.data.join("d"),
                park.clone(),
                l.outside.clone(),
                stop.clone(),
            );
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    // A real directory …
                    std::thread::sleep(std::time::Duration::from_micros(300));
                    // … then a link to the other tree …
                    if std::fs::rename(&d, &park).is_ok() {
                        let _ = symlink(&target, &d);
                    }
                    std::thread::sleep(std::time::Duration::from_micros(300));
                    // … and back.
                    let _ = std::fs::remove_file(&d);
                    let _ = std::fs::rename(&park, &d);
                }
            })
        };
        let started = std::time::Instant::now();
        let mut calls = 0u32;
        let touched = loop {
            calls += 1;
            // What root's command does once per run.
            let _ = keep_owner(&l.data);
            let hit =
                gid(&l.outside.join("shadow")) != l.b || gid(&l.outside.join("passwd")) != l.b;
            if hit || started.elapsed() > std::time::Duration::from_secs(3) {
                break hit;
            }
        };
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        swapper.join().expect("swapper");
        assert!(
            !touched,
            "after {calls} runs of keep_owner ({:?}) the files of {} (outside the data directory) \
             changed group from {} to {}: shadow={}, passwd={}",
            started.elapsed(),
            l.outside.display(),
            l.b,
            l.a,
            gid(&l.outside.join("shadow")),
            gid(&l.outside.join("passwd")),
        );
    }

    /// Where the directory's owner can make a hard link to a file it does
    /// not own (same file system, `fs.protected_hardlinks=0`), the entry
    /// shows the other owner: it is reported and the shared file is left
    /// as it is, while the rest of the tree is still given back.
    #[test]
    fn a_hard_link_to_a_file_of_another_owner_is_not_re_owned() {
        let Some(l) = lab("hardlink") else {
            eprintln!("skipped: the account has one group only");
            return;
        };
        std::fs::hard_link(l.outside.join("shadow"), l.data.join("sessions.bin")).expect("link");
        // What a root command leaves behind, in a folder and at the top.
        std::fs::create_dir(l.data.join("sub")).expect("sub");
        for f in ["panel.db-journal", "sub/made-by-root"] {
            std::fs::write(l.data.join(f), b"x").expect("file");
            chown(l.data.join(f), None, Some(l.b)).expect("foreign");
        }
        chown(l.data.join("sub"), None, Some(l.b)).expect("foreign");
        let e = keep_owner(&l.data).expect_err("the hard link is reported");
        assert!(e.contains("sessions.bin") && e.contains("hard link"), "{e}");
        for f in ["panel.db-journal", "sub", "sub/made-by-root"] {
            assert_eq!(gid(&l.data.join(f)), l.a, "{f} is given back");
        }
        assert_eq!(
            gid(&l.outside.join("shadow")),
            l.b,
            "keep_owner re-owned {} through the hard link sessions.bin in the data directory",
            l.outside.join("shadow").display()
        );
    }
}
