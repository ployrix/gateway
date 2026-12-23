//! Quick start: a whole configuration built from `--proxy` flags, so one
//! line runs a site with automatic HTTPS and no configuration file:
//!
//! ```text
//! ployrix-gateway --proxy example.com=127.0.0.1:8080
//! ```
//!
//! The document is an ordinary [`GatewayConfig`](ployrix_gateway_config::GatewayConfig)
//! and goes through the same validation as a file; `--print-config` writes
//! it out as the starting point for one.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

/// Let's Encrypt's production directory, the default CA.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt's staging directory (`--acme-staging`): untrusted
/// certificates, generous rate limits.
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const TENANT: &str = "quick";
const MAX_SITES: usize = 256;
const MAX_TARGETS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scheme {
    Http,
    Https,
}

/// One `--proxy <from>=<to>` flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub scheme: Scheme,
    /// `None`: every host name (`:8080=...`).
    pub host: Option<String>,
    pub port: u16,
    /// `ip:port` or `name:port`.
    pub targets: Vec<String>,
}

impl Site {
    /// `https://example.com`, `http://:8080`: how the site is reached.
    pub fn url(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let default = match self.scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let host = self.host.as_deref().unwrap_or("*");
        if self.port == default {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }
}

const EXAMPLE: &str = "for example --proxy example.com=127.0.0.1:8080, --proxy :8080=3000 \
                       or --proxy http://app.lan=10.0.0.5:80,10.0.0.6:80";

/// Parses `<from>=<to>[,<to>...]`.
///
/// `from`: `example.com` (HTTPS with a certificate from the CA, port 80
/// redirects), `http://example.com` (plain HTTP), `:8080` (plain HTTP on that
/// port for every name), with an optional `:port`. Names that cannot get a
/// public certificate (`localhost`, `*.localhost`, `*.local`, `*.lan`,
/// `*.test`, `*.internal`, a name without a dot) default to plain HTTP.
///
/// `to`: `host:port`, `http://host:port` or a bare port (`3000` is
/// `127.0.0.1:3000`); several, comma-separated, share the traffic.
pub fn parse_site(spec: &str) -> Result<Site, String> {
    let (from, to) = spec
        .split_once('=')
        .ok_or_else(|| format!("--proxy {spec:?}: expected <from>=<to>, {EXAMPLE}"))?;
    let (explicit, rest) = if let Some(r) = from.strip_prefix("https://") {
        (Some(Scheme::Https), r)
    } else if let Some(r) = from.strip_prefix("http://") {
        (Some(Scheme::Http), r)
    } else {
        (None, from)
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains('/') {
        return Err(format!(
            "--proxy {spec:?}: a path in <from> is not supported here; use a configuration file (`--print-config` writes one to start from)"
        ));
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("--proxy {spec:?}: port {p} is not 1 to 65535"))?;
            (h, Some(port))
        }
        Some(_) => {
            return Err(format!(
                "--proxy {spec:?}: <from> is a name with an optional :port, {EXAMPLE}"
            ));
        }
        None => (rest, None),
    };
    let host = host.trim().to_ascii_lowercase();
    let host = if host.is_empty() {
        None
    } else {
        if host.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "--proxy {spec:?}: {host} is an address, not a name; use :{port} to answer on every name",
                port = port.unwrap_or(80)
            ));
        }
        if host.starts_with("*.") {
            return Err(format!(
                "--proxy {spec:?}: wildcard names need a DNS-01 certificate; use a configuration file (docs/CONFIGURATION.md, `acme.dns_provider` or `acme.dns_hook`)"
            ));
        }
        if !valid_name(&host) {
            return Err(format!(
                "--proxy {spec:?}: {host:?} is not a valid host name"
            ));
        }
        Some(host)
    };
    let scheme = match (explicit, &host) {
        (Some(Scheme::Https), None) => {
            return Err(format!(
                "--proxy {spec:?}: HTTPS needs a name to get a certificate for (https://example.com=...)"
            ));
        }
        (Some(Scheme::Https), Some(h)) if !public_name(h) => {
            return Err(format!(
                "--proxy {spec:?}: a public CA does not issue certificates for {h}; use http://{h} or a configuration file with your own certificate"
            ));
        }
        (Some(s), _) => s,
        (None, Some(h)) if public_name(h) => Scheme::Https,
        (None, _) => Scheme::Http,
    };
    let port = port.unwrap_or(match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    });
    let mut targets = Vec::new();
    for t in to.split(',') {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        targets.push(parse_target(spec, t)?);
    }
    if targets.is_empty() {
        return Err(format!(
            "--proxy {spec:?}: nothing after '=' to send the requests to, {EXAMPLE}"
        ));
    }
    if targets.len() > MAX_TARGETS {
        return Err(format!("--proxy {spec:?}: at most {MAX_TARGETS} targets"));
    }
    targets.sort();
    if targets.windows(2).any(|w| w[0] == w[1]) {
        return Err(format!("--proxy {spec:?}: a target is given twice"));
    }
    Ok(Site {
        scheme,
        host,
        port,
        targets,
    })
}

fn parse_target(spec: &str, t: &str) -> Result<String, String> {
    if t.starts_with("unix:") || t.starts_with("https://") {
        return t
            .parse::<ployrix_gateway_config::TargetAddress>()
            .map(|a| a.to_string())
            .map_err(|why| format!("--proxy {spec:?}: {why}"));
    }
    let t = t.strip_prefix("http://").unwrap_or(t);
    let t = t.strip_suffix('/').unwrap_or(t);
    if t.contains('/') {
        return Err(format!(
            "--proxy {spec:?}: {t}: a path in a target is not supported here; use a configuration file"
        ));
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        let port = t
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("--proxy {spec:?}: port {t} is not 1 to 65535"))?;
        return Ok(format!("127.0.0.1:{port}"));
    }
    let Some((host, port)) = t.rsplit_once(':') else {
        return Err(format!(
            "--proxy {spec:?}: {t} has no port (host:port, or just the port for this machine)"
        ));
    };
    if port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(format!(
            "--proxy {spec:?}: {t}: port {port} is not 1 to 65535"
        ));
    }
    // `localhost` may resolve to ::1 while the app listens on 127.0.0.1.
    let host = if host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1"
    } else {
        host
    };
    Ok(format!("{host}:{port}"))
}

pub(crate) fn valid_name(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A name a public CA can issue a certificate for.
pub(crate) fn public_name(h: &str) -> bool {
    const LOCAL: [&str; 7] = [
        ".localhost",
        ".local",
        ".lan",
        ".test",
        ".internal",
        ".home.arpa",
        ".example",
    ];
    h.contains('.') && h != "localhost" && !LOCAL.iter().any(|s| h.ends_with(s))
}

/// Settings beside the sites.
#[derive(Debug, Clone)]
pub struct Options {
    pub sites: Vec<Site>,
    /// Address the listeners bind (default every IPv4 address).
    pub bind: IpAddr,
    /// Contact address sent to the CA.
    pub email: Option<String>,
    pub acme_directory: String,
    /// Extra roots for the CA's own HTTPS endpoint (a private CA).
    pub acme_ca_bundle: Option<PathBuf>,
    /// Absolute; the ACME account and certificates go below it.
    pub state_dir: PathBuf,
}

/// Builds the configuration document. Every check the configuration's own
/// validation makes still runs when the document is loaded.
pub fn document(o: &Options) -> Result<Value, String> {
    if o.sites.is_empty() {
        return Err(format!("no --proxy given, {EXAMPLE}"));
    }
    if o.sites.len() > MAX_SITES {
        return Err(format!("at most {MAX_SITES} --proxy flags"));
    }
    if let Some(e) = &o.email
        && (e.len() > 254
            || !e.contains('@')
            || e.starts_with('@')
            || e.ends_with('@')
            || e.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"?,<>".contains(&b)))
    {
        return Err(format!("--email {e:?}: not an e-mail address"));
    }
    if !o.state_dir.is_absolute() {
        return Err("the state directory must be an absolute path".into());
    }
    let storage = o
        .state_dir
        .join("acme")
        .to_str()
        .map(str::to_owned)
        .ok_or("the state directory's path is not UTF-8")?;
    let ca_bundle = match &o.acme_ca_bundle {
        Some(b) => Some(
            b.to_str()
                .map(str::to_owned)
                .ok_or("--acme-ca-bundle: the path is not UTF-8")?,
        ),
        None => None,
    };

    // Listeners, one per (scheme, port). Sites on HTTPS also need port 80:
    // the CA checks HTTP-01 there, and on 443 it redirects to HTTPS.
    let mut listeners: BTreeMap<(Scheme, u16), String> = BTreeMap::new();
    let any_https = o.sites.iter().any(|s| s.scheme == Scheme::Https);
    for s in &o.sites {
        listeners
            .entry((s.scheme, s.port))
            .or_insert_with(|| listener_name(s.scheme, s.port));
    }
    if any_https {
        listeners
            .entry((Scheme::Http, 80))
            .or_insert_with(|| listener_name(Scheme::Http, 80));
    }
    let mut ports: BTreeMap<u16, Scheme> = BTreeMap::new();
    for &(scheme, port) in listeners.keys() {
        if let Some(other) = ports.insert(port, scheme)
            && other != scheme
        {
            return Err(format!(
                "port {port} is asked to serve both HTTP and HTTPS; give one of the sites another port"
            ));
        }
    }

    let mut seen: BTreeMap<(u16, String), usize> = BTreeMap::new();
    let mut redirects = std::collections::BTreeSet::new();
    let mut upstreams = Vec::new();
    let mut routes = Vec::new();
    let mut certificates = Vec::new();
    for (i, s) in o.sites.iter().enumerate() {
        let id = format!("site-{}", i + 1);
        let host = s.host.clone().unwrap_or_else(|| "*".into());
        if let Some(first) = seen.insert((s.port, host.clone()), i) {
            return Err(if redirects.contains(&(s.port, host.clone())) {
                format!(
                    "{} is also given as HTTPS (--proxy {}); drop it, port 80 redirects HTTPS sites already",
                    s.url(),
                    first + 1
                )
            } else {
                format!(
                    "{} is given twice (--proxy {} and {})",
                    s.url(),
                    first + 1,
                    i + 1
                )
            });
        }
        upstreams.push(json!({
            "id": id,
            "tenant": TENANT,
            "targets": s.targets.iter().map(|t| json!({"address": t})).collect::<Vec<_>>(),
            "passive_health": {},
        }));
        routes.push(json!({
            "id": id,
            "tenant": TENANT,
            "listeners": [listeners[&(s.scheme, s.port)]],
            "hosts": [host],
            "action": {"type": "forward", "upstream": id},
        }));
        if s.scheme == Scheme::Https {
            certificates.push(json!({"name": id, "hosts": [host]}));
            // Plain HTTP on 80 goes to HTTPS; a redirect to another port
            // would need that port in the URL, so only the default one.
            if s.port == 443 {
                let key = (80, host.clone());
                if let Some(first) = seen.get(&key) {
                    return Err(format!(
                        "{} is also given as plain HTTP (--proxy {}); drop one, port 80 redirects HTTPS sites already",
                        s.url(),
                        first + 1
                    ));
                }
                seen.insert(key.clone(), i);
                redirects.insert(key);
                routes.push(json!({
                    "id": format!("{id}-to-https"),
                    "tenant": TENANT,
                    "listeners": [listeners[&(Scheme::Http, 80)]],
                    "hosts": [host],
                    "action": {"type": "redirect_https"},
                }));
            }
        }
    }

    let mut doc = json!({
        "version": 1,
        "listeners": listeners.iter().map(|(&(scheme, port), name)| json!({
            "name": name,
            "address": std::net::SocketAddr::new(o.bind, port).to_string(),
            "protocol": match scheme { Scheme::Http => "http", Scheme::Https => "https" },
        })).collect::<Vec<_>>(),
        "upstreams": upstreams,
        "routes": routes,
    });
    if any_https {
        let mut acme = json!({
            "directory_url": o.acme_directory,
            "agree_to_terms": true,
            "storage_dir": storage,
            "certificates": certificates,
        });
        if let Some(e) = &o.email {
            acme["contact"] = json!([format!("mailto:{e}")]);
        }
        if let Some(b) = ca_bundle {
            acme["ca_bundle"] = json!(b);
        }
        doc["acme"] = acme;
    }
    Ok(doc)
}

fn listener_name(scheme: Scheme, port: u16) -> String {
    match (scheme, port) {
        (Scheme::Http, 80) => "http".into(),
        (Scheme::Https, 443) => "https".into(),
        (Scheme::Http, p) => format!("http-{p}"),
        (Scheme::Https, p) => format!("https-{p}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::GatewayConfig;

    fn opts(specs: &[&str]) -> Options {
        Options {
            sites: specs.iter().map(|s| parse_site(s).expect(s)).collect(),
            bind: IpAddr::from([0, 0, 0, 0]),
            email: Some("ops@example.com".into()),
            acme_directory: LETS_ENCRYPT.into(),
            acme_ca_bundle: None,
            state_dir: "/var/lib/ployrix-gateway".into(),
        }
    }

    fn load(specs: &[&str]) -> (Value, GatewayConfig) {
        let doc = document(&opts(specs)).expect("document");
        let cfg = GatewayConfig::from_json(doc.to_string().as_bytes()).expect("valid document");
        (doc, cfg)
    }

    #[test]
    fn a_public_name_gets_https_a_certificate_and_a_redirect() {
        let (doc, _) = load(&["example.com=127.0.0.1:8080"]);
        assert_eq!(doc["listeners"][0]["name"], "http");
        assert_eq!(doc["listeners"][0]["address"], "0.0.0.0:80");
        assert_eq!(doc["listeners"][1]["name"], "https");
        assert_eq!(doc["listeners"][1]["protocol"], "https");
        assert_eq!(doc["routes"][0]["listeners"][0], "https");
        assert_eq!(doc["routes"][0]["action"]["upstream"], "site-1");
        assert_eq!(doc["routes"][1]["listeners"][0], "http");
        assert_eq!(doc["routes"][1]["action"]["type"], "redirect_https");
        assert_eq!(doc["acme"]["certificates"][0]["hosts"][0], "example.com");
        assert_eq!(doc["acme"]["contact"][0], "mailto:ops@example.com");
        assert_eq!(doc["acme"]["storage_dir"], "/var/lib/ployrix-gateway/acme");
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn local_names_and_bare_ports_are_plain_http_without_acme() {
        for spec in [
            "app.localhost=3000",
            "app.lan=3000",
            "intranet=3000",
            ":8080=3000",
        ] {
            let site = parse_site(spec).expect(spec);
            assert_eq!(site.scheme, Scheme::Http, "{spec}");
        }
        let (doc, _) = load(&[":8080=3000", "http://shop.example.com=10.0.0.5:80"]);
        assert!(doc.get("acme").is_none());
        assert_eq!(doc["routes"][0]["hosts"][0], "*");
        assert_eq!(doc["routes"][0]["listeners"][0], "http-8080");
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "127.0.0.1:3000"
        );
    }

    #[test]
    fn several_targets_share_one_upstream() {
        let site = parse_site("api.example.com=http://10.0.0.6:80/, 10.0.0.5:80").unwrap();
        assert_eq!(site.targets, ["10.0.0.5:80", "10.0.0.6:80"]);
        assert!(parse_site("a.example.com=10.0.0.5:80,10.0.0.5:80").is_err());
    }

    #[test]
    fn a_unix_socket_is_a_target() {
        let site = parse_site("example.com=unix:/run/app/app.sock").unwrap();
        assert_eq!(site.targets, ["unix:/run/app/app.sock"]);
        let err = parse_site("example.com=unix:run/app.sock").unwrap_err();
        assert!(err.contains("must be absolute"), "{err}");
    }

    #[test]
    fn an_application_behind_tls_is_a_target() {
        let doc = document(&opts(&["example.com=https://app.internal:8443"])).unwrap();
        assert_eq!(
            doc["upstreams"][0]["targets"][0]["address"],
            "https://app.internal:8443"
        );
    }

    #[test]
    fn localhost_targets_use_the_ipv4_loopback() {
        let site = parse_site("example.com=localhost:8080").unwrap();
        assert_eq!(site.targets, ["127.0.0.1:8080"]);
    }

    #[test]
    fn mistakes_are_explained() {
        for (spec, says) in [
            ("example.com", "expected <from>=<to>"),
            ("example.com=", "nothing after '='"),
            ("example.com=10.0.0.5", "has no port"),
            ("example.com=https://10.0.0.5/app", "without a path"),
            ("example.com/api=8080", "a path in <from>"),
            ("*.example.com=8080", "wildcard names"),
            ("10.0.0.1=8080", "is an address"),
            ("https://:443=8080", "HTTPS needs a name"),
            ("https://app.lan=8080", "does not issue certificates"),
            ("example.com:70000=8080", "is not 1 to 65535"),
            ("example.com=0", "is not 1 to 65535"),
            ("exa_mple.com=8080", "not a valid host name"),
        ] {
            let e = parse_site(spec).expect_err(spec);
            assert!(e.contains(says), "{spec}: {e}");
        }
    }

    #[test]
    fn conflicts_between_sites_are_refused() {
        let twice = document(&opts(&["example.com=1", "example.com=2"])).unwrap_err();
        assert!(twice.contains("given twice"), "{twice}");
        let both = document(&opts(&["example.com=1", "http://example.com=2"])).unwrap_err();
        assert!(both.contains("also given as HTTPS"), "{both}");
        let both = document(&opts(&["http://example.com=2", "example.com=1"])).unwrap_err();
        assert!(both.contains("also given as plain HTTP"), "{both}");
        let port = document(&opts(&["example.com:8000=1", "http://b.lan:8000=2"])).unwrap_err();
        assert!(port.contains("both HTTP and HTTPS"), "{port}");
        let mut o = opts(&["example.com=1"]);
        for bad in ["not an address", "ops@example.com?cc=x"] {
            o.email = Some(bad.into());
            assert!(document(&o).unwrap_err().contains("--email"), "{bad}");
        }
        o.email = None;
        use std::os::unix::ffi::OsStrExt;
        o.state_dir = PathBuf::from(std::ffi::OsStr::from_bytes(b"/var/lib/\xff"));
        assert!(document(&o).unwrap_err().contains("not UTF-8"));
    }

    #[test]
    fn an_https_site_on_another_port_still_answers_the_ca_on_80() {
        let (doc, _) = load(&["example.com:8443=8080"]);
        let names: Vec<_> = doc["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["http", "https-8443"]);
        // No redirect to a port the URL would have to name.
        assert_eq!(doc["routes"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn many_sites_load_as_one_valid_document() {
        let (_, cfg) = load(&[
            "example.com=8080",
            "www.example.com=8080",
            "api.example.com=10.0.0.5:80,10.0.0.6:80",
            "http://intranet.lan=9000",
            ":8081=9001",
        ]);
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["routes"].as_array().unwrap().len(), 8);
    }
}
