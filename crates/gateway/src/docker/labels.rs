//! The `ployrix.gateway.*` labels a container carries to be routed, read
//! strictly: an unknown key or a bad value refuses that container (reported,
//! never a crash), and a container without `ployrix.gateway.enable=true` is
//! not looked at.
//!
//! | Label | Value |
//! |---|---|
//! | `enable` | `true` (required) or `false` |
//! | `hosts` | comma-separated names, at most 16 (`*.example.com` only with `tls=off` or `tls=file`) |
//! | `port` | the container's port; optional when it exposes exactly one TCP port |
//! | `scheme` | `http` (default) or `https`: the container itself speaks TLS; its certificate is checked |
//! | `server_name` | with `scheme=https`: the name its certificate is for (needed unless `pins` is set: a container is reached by its address) |
//! | `pins` | with `scheme=https`: comma-separated `sha256:<64 hex digits>` fingerprints of the only certificates accepted, for a self-signed one |
//! | `path` | path prefix (default `/`) |
//! | `strip_path` | `true`: the prefix is removed before the request goes upstream |
//! | `tls` | `auto` (default: HTTPS with an ACME certificate for public names, plain HTTP otherwise), `acme`, `file` (HTTPS with a certificate of the configuration file), `off` |
//! | `priority` | integer |
//! | `network` | network whose address is used, when the container has several |
//! | `health_path` | active health check path |
//! | `compress` | `true` |
//! | `allow` | comma-separated IPs or CIDRs allowed; others get 403 |
//! | `deny` | comma-separated IPs or CIDRs refused with 403, those `allow` names among them |
//! | `rate_limit` | `<average>` or `<average>/<burst>` requests per second |
//! | `basic_auth` | comma-separated `user:bcrypt-hash` |
//! | `request_headers.<Name>` / `response_headers.<Name>` | header value (empty removes it) |
//! | `cache` | `static`: the browser cache policy for static assets (`browser_cache` preset `static`) |
//! | `optimize` | `wordpress`: the WordPress browser cache preset (wins over `cache=static`) |
//! | `protection` | `off`, `standard` or `adaptive`: the protection profile of the container's route and upstream (`limits.protection`) |
//! | `max_connections` | 0 to 1000000: requests at once toward the container's upstream (`upstreams[].limits.max_connections`; 0 off) |
//! | `max_queue` | 0 to 1000000: requests that may wait for one of those places (`upstreams[].limits.max_queue`) |
//! | `security` | `disabled`, `standard` or `strict`: the security header profile of the container's route (`middlewares.security_headers`; `custom` needs the configuration document, and `response_headers.<Name>` sets single headers) |
//! | `cache.ttl` | lifetime of unversioned assets: seconds, or `30d`, `12h`, `90m`, `600s` (at most 365 days); needs `cache` or `optimize` |

use ployrix_gateway_config::BrowserCachePreset;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const PREFIX: &str = "ployrix.gateway.";
const MAX_LABELS: usize = 64;
const MAX_VALUE: usize = 4096;
const MAX_HOSTS: usize = 16;
const MAX_LIST: usize = 64;
const MAX_HEADERS: usize = 16;

/// What the provider knows of a container (from the container list).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub name: String,
    /// Creation time (seconds): the oldest container wins a conflict.
    pub created: i64,
    pub labels: BTreeMap<String, String>,
    /// Network name -> the container's address on it.
    pub networks: BTreeMap<String, Option<IpAddr>>,
    /// Exposed TCP ports.
    pub ports: Vec<u16>,
    /// Instances that share one upstream (a Consul or Nomad service);
    /// absent: Compose replicas, else the container alone.
    pub group: Option<String>,
    /// A Swarm service in `dnsrr` endpoint mode: it has no virtual address
    /// to route to.
    pub dnsrr: bool,
}

impl Container {
    /// Short id for reports.
    pub fn short_id(&self) -> &str {
        &self.id[..self.id.len().min(12)]
    }

    /// Compose replicas of one service share an upstream.
    pub fn group(&self) -> String {
        if let Some(g) = &self.group {
            return g.clone();
        }
        match (
            self.labels.get("com.docker.compose.project"),
            self.labels.get("com.docker.compose.service"),
        ) {
            // Length-prefixed: a project name containing `/` cannot pose
            // as another project's service.
            (Some(p), Some(s)) => format!("compose:{}:{p}/{s}", p.len()),
            _ => format!("container:{}", self.id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls {
    Auto,
    Acme,
    File,
    Off,
}

/// A container's routing, as its labels describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub hosts: Vec<String>,
    pub path: String,
    pub path_regex: Option<String>,
    pub strip_path: bool,
    pub port: Option<u16>,
    /// `scheme=https`: the container is reached over TLS, recognized by
    /// `server_name` or `pins`.
    pub https: bool,
    pub server_name: Option<String>,
    pub pins: Vec<String>,
    pub tls: Tls,
    pub priority: i32,
    pub network: Option<String>,
    pub health_path: Option<String>,
    pub compress: bool,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub rate_limit: Option<(u32, u32)>,
    pub basic_auth: Vec<(String, String)>,
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
    /// The browser cache policy (`cache`, `optimize`, `cache.ttl`): the
    /// preset and the lifetime of unversioned assets.
    pub browser_cache: Option<(BrowserCachePreset, Option<u32>)>,
    /// `protection`, `max_connections`, `max_queue`.
    pub protection: Option<ployrix_gateway_config::Protection>,
    pub max_connections: Option<u32>,
    pub max_queue: Option<u32>,
    /// `security`: the route's security header profile.
    pub security: Option<ployrix_gateway_config::SecurityProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No `enable=true`: not the gateway's business.
    Ignored,
    Site(Box<Site>),
    /// Labels that cannot be used, with the reason.
    Bad(String),
}

fn flag(key: &str, v: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{PREFIX}{key}={v:?}: true or false")),
    }
}

fn list(key: &str, v: &str, max: usize) -> Result<Vec<String>, String> {
    let items: Vec<String> = v
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() || items.len() > max {
        return Err(format!("{PREFIX}{key}: 1 to {max} comma-separated values"));
    }
    Ok(items)
}

/// `30d`, `12h`, `90m`, `600s` or plain seconds, at most 365 days.
fn duration(key: &str, v: &str) -> Result<u32, String> {
    let (digits, unit) = match v.as_bytes().last() {
        Some(b'd') => (&v[..v.len() - 1], 86_400),
        Some(b'h') => (&v[..v.len() - 1], 3_600),
        Some(b'm') => (&v[..v.len() - 1], 60),
        Some(b's') => (&v[..v.len() - 1], 1),
        _ => (v, 1),
    };
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .and_then(|n| n.checked_mul(unit))
        .filter(|n| *n <= u64::from(ployrix_gateway_config::BROWSER_CACHE_VERSIONED_TTL))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| {
            format!("{PREFIX}{key}={v:?}: seconds or a number with d, h, m or s, at most 365d")
        })
}

fn header_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Reads a container's labels.
pub fn read(c: &Container) -> Verdict {
    let ours: Vec<(&str, &str)> = c
        .labels
        .iter()
        .filter_map(|(k, v)| k.strip_prefix(PREFIX).map(|k| (k, v.as_str())))
        .collect();
    match ours.iter().find(|(k, _)| *k == "enable").map(|(_, v)| *v) {
        None => return Verdict::Ignored,
        Some("false") => return Verdict::Ignored,
        Some("true") => {}
        Some(v) => return Verdict::Bad(format!("{PREFIX}enable={v:?}: true or false")),
    }
    match parse(&ours) {
        Ok(site) => Verdict::Site(Box::new(site)),
        Err(e) => Verdict::Bad(e),
    }
}

fn parse(ours: &[(&str, &str)]) -> Result<Site, String> {
    if ours.len() > MAX_LABELS {
        return Err(format!("more than {MAX_LABELS} {PREFIX}* labels"));
    }
    let mut s = Site {
        path_regex: None,
        hosts: Vec::new(),
        path: "/".into(),
        strip_path: false,
        port: None,
        https: false,
        server_name: None,
        pins: Vec::new(),
        tls: Tls::Auto,
        priority: 0,
        network: None,
        health_path: None,
        compress: false,
        allow: Vec::new(),
        deny: Vec::new(),
        rate_limit: None,
        basic_auth: Vec::new(),
        request_headers: BTreeMap::new(),
        response_headers: BTreeMap::new(),
        browser_cache: None,
        protection: None,
        max_connections: None,
        max_queue: None,
        security: None,
    };
    let (mut cache, mut optimize, mut ttl) = (false, false, None);
    for &(key, v) in ours {
        // Keys are echoed in reports and logs: bounded first.
        if key.len() > 128 {
            return Err(format!("a {PREFIX}* label key longer than 128 characters"));
        }
        if v.len() > MAX_VALUE || v.bytes().any(|b| b.is_ascii_control()) {
            return Err(format!(
                "{PREFIX}{key}: at most {MAX_VALUE} printable characters"
            ));
        }
        match key {
            "enable" => {}
            "hosts" => {
                for h in list(key, v, MAX_HOSTS)? {
                    let h = h.to_ascii_lowercase();
                    let name = h.strip_prefix("*.").unwrap_or(&h);
                    if !crate::quick::valid_name(name) || h.parse::<IpAddr>().is_ok() {
                        return Err(format!("{PREFIX}hosts: {h:?} is not a host name"));
                    }
                    if s.hosts.contains(&h) {
                        return Err(format!("{PREFIX}hosts: {h} is given twice"));
                    }
                    s.hosts.push(h);
                }
            }
            "port" => {
                s.port = Some(
                    v.parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or_else(|| format!("{PREFIX}port={v:?}: 1 to 65535"))?,
                );
            }
            "scheme" => {
                s.https = match v {
                    "http" => false,
                    "https" => true,
                    _ => return Err(format!("{PREFIX}scheme={v:?}: http or https")),
                }
            }
            "server_name" => {
                let name = v.to_ascii_lowercase();
                if !crate::quick::valid_name(&name) {
                    return Err(format!("{PREFIX}server_name={v:?}: a host name"));
                }
                s.server_name = Some(name);
            }
            "pins" => {
                s.pins = list(key, v, ployrix_gateway_config::MAX_UPSTREAM_PINS)?;
            }
            "path" => {
                if !v.starts_with('/')
                    || v.contains("//")
                    || v.contains("/../")
                    || v.ends_with("/..")
                {
                    return Err(format!("{PREFIX}path={v:?}: a path starting with /"));
                }
                s.path = v.to_owned();
            }
            "path_regex" => {
                ployrix_gateway_config::path_regex::PathRegex::path_size(v)
                    .map_err(|e| format!("{PREFIX}path_regex: {e}"))?;
                s.path_regex = Some(v.to_owned());
            }
            "strip_path" => s.strip_path = flag(key, v)?,
            "tls" => {
                s.tls = match v {
                    "auto" => Tls::Auto,
                    "acme" => Tls::Acme,
                    "file" => Tls::File,
                    "off" => Tls::Off,
                    _ => return Err(format!("{PREFIX}tls={v:?}: auto, acme, file or off")),
                }
            }
            "priority" => {
                s.priority = v
                    .parse::<i32>()
                    .ok()
                    .filter(|p| (-10_000..=10_000).contains(p))
                    .ok_or_else(|| format!("{PREFIX}priority={v:?}: -10000 to 10000"))?;
            }
            "network" => {
                if v.is_empty() || v.len() > 255 {
                    return Err(format!("{PREFIX}network: a network name"));
                }
                s.network = Some(v.to_owned());
            }
            "health_path" => {
                if !v.starts_with('/') {
                    return Err(format!("{PREFIX}health_path={v:?}: a path starting with /"));
                }
                s.health_path = Some(v.to_owned());
            }
            "compress" => s.compress = flag(key, v)?,
            "protection" => {
                use ployrix_gateway_config::Protection;
                s.protection = Some(match v {
                    "off" => Protection::Off,
                    "standard" => Protection::Standard,
                    "adaptive" => Protection::Adaptive,
                    _ => {
                        return Err(format!(
                            "{PREFIX}protection={v:?}: off, standard or adaptive"
                        ));
                    }
                });
            }
            "max_connections" | "max_queue" => {
                let n = v
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n <= 1_000_000)
                    .ok_or_else(|| format!("{PREFIX}{key}={v:?}: 0 to 1000000"))?;
                if key == "max_queue" {
                    s.max_queue = Some(n);
                } else {
                    s.max_connections = Some(n);
                }
            }
            "security" => {
                use ployrix_gateway_config::SecurityProfile;
                s.security = Some(match v {
                    "disabled" => SecurityProfile::Disabled,
                    "standard" => SecurityProfile::Standard,
                    "strict" => SecurityProfile::Strict,
                    _ => {
                        return Err(format!(
                            "{PREFIX}security={v:?}: disabled, standard or strict (custom needs the configuration document)"
                        ));
                    }
                });
            }
            "cache" => match v {
                "static" => cache = true,
                _ => return Err(format!("{PREFIX}cache={v:?}: static")),
            },
            "optimize" => match v {
                "wordpress" => optimize = true,
                _ => return Err(format!("{PREFIX}optimize={v:?}: wordpress")),
            },
            "cache.ttl" => ttl = Some(duration(key, v)?),
            "allow" => s.allow = list(key, v, MAX_LIST)?,
            "deny" => s.deny = list(key, v, MAX_LIST)?,
            "rate_limit" => {
                let (a, b) = v.split_once('/').unwrap_or((v, v));
                let n = |x: &str| x.trim().parse::<u32>().ok().filter(|n| *n > 0);
                match (n(a), n(b)) {
                    (Some(a), Some(b)) => s.rate_limit = Some((a, b)),
                    _ => {
                        return Err(format!(
                            "{PREFIX}rate_limit={v:?}: <average> or <average>/<burst> per second"
                        ));
                    }
                }
            }
            "basic_auth" => {
                for entry in list(key, v, MAX_LIST)? {
                    let (u, h) = entry
                        .split_once(':')
                        .ok_or_else(|| format!("{PREFIX}basic_auth: user:bcrypt-hash entries"))?;
                    if u.is_empty() || h.is_empty() {
                        return Err(format!("{PREFIX}basic_auth: user:bcrypt-hash entries"));
                    }
                    s.basic_auth.push((u.to_owned(), h.to_owned()));
                }
            }
            _ => {
                let (map, name) = if let Some(n) = key.strip_prefix("request_headers.") {
                    (&mut s.request_headers, n)
                } else if let Some(n) = key.strip_prefix("response_headers.") {
                    (&mut s.response_headers, n)
                } else {
                    return Err(format!("unknown label {PREFIX}{key}"));
                };
                if !header_name_ok(name) {
                    return Err(format!("{PREFIX}{key}: not a header name"));
                }
                if map.len() >= MAX_HEADERS {
                    return Err(format!("at most {MAX_HEADERS} headers of each kind"));
                }
                if map
                    .insert(name.to_ascii_lowercase(), v.to_owned())
                    .is_some()
                {
                    return Err(format!("{PREFIX}{key}: the header is given twice"));
                }
            }
        }
    }
    if s.hosts.is_empty() {
        return Err(format!(
            "{PREFIX}hosts is required with {PREFIX}enable=true"
        ));
    }
    let recognized = s.server_name.is_some() || !s.pins.is_empty();
    match (s.https, recognized) {
        // Its certificate is not for the address it is reached by: every
        // request would answer 502.
        (true, false) => {
            return Err(format!(
                "{PREFIX}scheme=https needs {PREFIX}server_name (the name its certificate is for) or {PREFIX}pins"
            ));
        }
        (false, true) => {
            return Err(format!(
                "{PREFIX}server_name and {PREFIX}pins need {PREFIX}scheme=https"
            ));
        }
        _ => {}
    }
    s.browser_cache = match (optimize, cache) {
        (true, _) => Some((BrowserCachePreset::Wordpress, ttl)),
        (false, true) => Some((BrowserCachePreset::Static, ttl)),
        (false, false) if ttl.is_some() => {
            return Err(format!(
                "{PREFIX}cache.ttl needs {PREFIX}cache=static or {PREFIX}optimize=wordpress"
            ));
        }
        (false, false) => None,
    };
    let wildcard = s.hosts.iter().any(|h| h.starts_with("*."));
    if wildcard && matches!(s.tls, Tls::Auto | Tls::Acme) {
        return Err(format!(
            "{PREFIX}hosts: wildcard names need tls=off or tls=file (a certificate of the configuration file)"
        ));
    }
    if s.tls == Tls::Acme
        && let Some(h) = s.hosts.iter().find(|h| !crate::quick::public_name(h))
    {
        return Err(format!(
            "{PREFIX}tls=acme: a public CA does not issue certificates for {h}"
        ));
    }
    if s.strip_path && s.path == "/" {
        return Err(format!("{PREFIX}strip_path needs {PREFIX}path"));
    }
    Ok(s)
}

/// Whether the site is served over HTTPS.
pub fn https(s: &Site) -> bool {
    match s.tls {
        Tls::Off => false,
        Tls::Acme | Tls::File => true,
        Tls::Auto => s.hosts.iter().all(|h| crate::quick::public_name(h)),
    }
}

/// Why a `dnsrr` Swarm service cannot be routed.
pub const DNSRR_REASON: &str =
    "endpoint mode dnsrr has no virtual IP to route to; use endpoint mode vip";

/// Where the container is reached: an address on the chosen network and the
/// port.
pub fn target(c: &Container, s: &Site, only_network: Option<&str>) -> Result<String, String> {
    if c.dnsrr {
        return Err(DNSRR_REASON.into());
    }
    let want = s.network.as_deref().or(only_network);
    if let (Some(l), Some(o)) = (s.network.as_deref(), only_network)
        && l != o
    {
        return Err(format!(
            "{PREFIX}network={l} but the gateway only reads network {o}"
        ));
    }
    let ip = match want {
        Some(n) => c
            .networks
            .get(n)
            .ok_or_else(|| format!("not on network {n}"))?
            .ok_or_else(|| format!("no address on network {n}"))?,
        None => {
            let with_ip: Vec<_> = c
                .networks
                .iter()
                .filter_map(|(n, ip)| ip.map(|ip| (n, ip)))
                .collect();
            match with_ip.as_slice() {
                [(_, ip)] => *ip,
                [] => return Err("no network address (network mode host or none?)".into()),
                more => {
                    return Err(format!(
                        "on {} networks ({}): name one with {PREFIX}network",
                        more.len(),
                        more.iter()
                            .map(|(n, _)| n.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
    };
    let port = match (s.port, c.ports.as_slice()) {
        (Some(p), _) => p,
        (None, [p]) => *p,
        (None, []) => return Err(format!("no exposed port: set {PREFIX}port")),
        (None, _) => return Err(format!("several exposed ports: set {PREFIX}port")),
    };
    Ok(std::net::SocketAddr::new(ip, port).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn container(id: &str, labels: &[(&str, &str)]) -> Container {
        Container {
            id: format!("{id:0<64}"),
            name: id.into(),
            created: 0,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            networks: [("web".to_owned(), Some(IpAddr::from([172, 20, 0, 5])))].into(),
            ports: vec![80],
            group: None,
            dnsrr: false,
        }
    }

    #[test]
    fn a_dnsrr_service_is_refused_with_its_real_cause() {
        let on = [
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "a.lan"),
        ];
        let mut c = container("svc", &on);
        c.dnsrr = true;
        c.networks.clear();
        let e = target(&c, &site(&on), None).unwrap_err();
        assert_eq!(
            e,
            "endpoint mode dnsrr has no virtual IP to route to; use endpoint mode vip"
        );
        // Without dnsrr, no address still points at the network mode.
        c.dnsrr = false;
        let e = target(&c, &site(&on), None).unwrap_err();
        assert!(e.contains("network mode host or none"), "{e}");
    }

    fn site(labels: &[(&str, &str)]) -> Site {
        match read(&container("a", labels)) {
            Verdict::Site(s) => *s,
            other => panic!("{labels:?}: {other:?}"),
        }
    }

    fn bad(labels: &[(&str, &str)]) -> String {
        match read(&container("a", labels)) {
            Verdict::Bad(e) => e,
            other => panic!("{labels:?}: accepted as {other:?}"),
        }
    }

    #[test]
    fn only_enabled_containers_are_read() {
        assert_eq!(read(&container("a", &[])), Verdict::Ignored);
        assert_eq!(
            read(&container(
                "a",
                &[("ployrix.gateway.hosts", "a.example.com")]
            )),
            Verdict::Ignored
        );
        assert_eq!(
            read(&container(
                "a",
                &[
                    ("ployrix.gateway.enable", "false"),
                    ("ployrix.gateway.hosts", "x")
                ]
            )),
            Verdict::Ignored
        );
        assert!(bad(&[("ployrix.gateway.enable", "yes")]).contains("true or false"));
    }

    #[test]
    fn a_full_label_set_is_read() {
        let s = site(&[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "App.Example.com, www.example.com"),
            ("ployrix.gateway.port", "8080"),
            ("ployrix.gateway.path", "/api"),
            ("ployrix.gateway.strip_path", "true"),
            ("ployrix.gateway.priority", "5"),
            ("ployrix.gateway.compress", "true"),
            ("ployrix.gateway.allow", "10.0.0.0/8, 192.168.1.1"),
            ("ployrix.gateway.deny", "10.1.0.0/16"),
            ("ployrix.gateway.rate_limit", "100/200"),
            ("ployrix.gateway.health_path", "/health"),
            ("ployrix.gateway.request_headers.X-Env", "prod"),
            ("ployrix.gateway.response_headers.Server", ""),
            ("com.docker.compose.service", "web"),
        ]);
        assert_eq!(s.hosts, ["app.example.com", "www.example.com"]);
        assert_eq!(
            (s.port, s.path.as_str(), s.strip_path),
            (Some(8080), "/api", true)
        );
        assert_eq!(s.allow, ["10.0.0.0/8", "192.168.1.1"]);
        assert_eq!(s.deny, ["10.1.0.0/16"]);
        assert_eq!(s.rate_limit, Some((100, 200)));
        assert_eq!(s.request_headers["x-env"], "prod");
        assert!(https(&s));
    }

    #[test]
    fn browser_cache_labels() {
        let base = [
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "a.example.com"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            site(&[&base[..], extra].concat()).browser_cache
        };
        assert_eq!(with(&[]), None);
        assert_eq!(
            with(&[("ployrix.gateway.cache", "static")]),
            Some((BrowserCachePreset::Static, None))
        );
        assert_eq!(
            with(&[
                ("ployrix.gateway.cache", "static"),
                ("ployrix.gateway.cache.ttl", "30d")
            ]),
            Some((BrowserCachePreset::Static, Some(2_592_000)))
        );
        // `optimize=wordpress` wins over `cache=static`.
        assert_eq!(
            with(&[
                ("ployrix.gateway.cache", "static"),
                ("ployrix.gateway.optimize", "wordpress"),
                ("ployrix.gateway.cache.ttl", "12h")
            ]),
            Some((BrowserCachePreset::Wordpress, Some(43_200)))
        );
        for (v, secs) in [
            ("600", 600),
            ("600s", 600),
            ("90m", 5_400),
            ("365d", 31_536_000),
            ("0", 0),
        ] {
            assert_eq!(duration("cache.ttl", v), Ok(secs), "{v}");
        }
        for v in ["366d", "", "d", "1w", "-1", "1.5d", "99999999999999999999"] {
            assert!(duration("cache.ttl", v).is_err(), "{v}");
        }
        let e = |extra: &[(&str, &str)]| bad(&[&base[..], extra].concat());
        assert!(e(&[("ployrix.gateway.cache", "html")]).contains("static"));
        assert!(e(&[("ployrix.gateway.optimize", "drupal")]).contains("wordpress"));
        assert!(e(&[("ployrix.gateway.cache.ttl", "30d")]).contains("needs"));
        assert!(
            e(&[
                ("ployrix.gateway.cache", "static"),
                ("ployrix.gateway.cache.ttl", "2y")
            ])
            .contains("at most 365d")
        );
    }

    #[test]
    fn bad_labels_are_explained() {
        let e = |k: &str, v: &str, says: &str| {
            let got = bad(&[
                ("ployrix.gateway.enable", "true"),
                ("ployrix.gateway.hosts", "a.example.com"),
                (k, v),
            ]);
            assert!(got.contains(says), "{k}={v}: {got}");
        };
        e("ployrix.gateway.port", "0", "1 to 65535");
        e("ployrix.gateway.port", "http", "1 to 65535");
        e("ployrix.gateway.path", "api", "starting with /");
        e("ployrix.gateway.path", "/a/../b", "starting with /");
        e("ployrix.gateway.tls", "yes", "auto, acme, file or off");
        e("ployrix.gateway.rate_limit", "fast", "<average>");
        e("ployrix.gateway.rate_limit", "0", "<average>");
        e("ployrix.gateway.basic_auth", "bob", "user:bcrypt-hash");
        e(
            "ployrix.gateway.routers.x.rule",
            "Host(`a`)",
            "unknown label",
        );
        e(
            "ployrix.gateway.request_headers.Bad Name",
            "x",
            "not a header name",
        );
        e("ployrix.gateway.priority", "99999999999", "-10000 to 10000");
        e("ployrix.gateway.compress", "1", "true or false");
        e(
            "ployrix.gateway.hosts",
            "a.example.com,a.example.com",
            "given twice",
        );
        e("ployrix.gateway.hosts", "10.0.0.1", "not a host name");
        e(
            "ployrix.gateway.hosts",
            "*.example.com",
            "wildcard names need",
        );
        e(
            "ployrix.gateway.strip_path",
            "true",
            "needs ployrix.gateway.path",
        );
        e("ployrix.gateway.path", "/a\u{7}", "printable");
        let none = bad(&[("ployrix.gateway.enable", "true")]);
        assert!(none.contains("hosts is required"), "{none}");
        let local = bad(&[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "app.lan"),
            ("ployrix.gateway.tls", "acme"),
        ]);
        assert!(local.contains("does not issue"), "{local}");
    }

    #[test]
    fn local_names_default_to_plain_http_and_wildcards_take_a_file_certificate() {
        let s = site(&[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "app.lan"),
        ]);
        assert!(!https(&s));
        let w = site(&[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "*.example.com"),
            ("ployrix.gateway.tls", "file"),
        ]);
        assert!(https(&w));
    }

    #[test]
    fn the_target_comes_from_the_one_network_and_the_one_port() {
        let base = &[
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "a.lan"),
        ];
        let mut c = container("a", base);
        let s = site(base);
        assert_eq!(target(&c, &s, None).unwrap(), "172.20.0.5:80");
        c.ports = vec![80, 443];
        assert!(
            target(&c, &s, None)
                .unwrap_err()
                .contains("several exposed ports")
        );
        c.ports = vec![80];
        c.networks
            .insert("db".into(), Some(IpAddr::from([172, 21, 0, 5])));
        assert!(target(&c, &s, None).unwrap_err().contains("name one with"));
        assert_eq!(target(&c, &s, Some("db")).unwrap(), "172.21.0.5:80");
        assert!(
            target(&c, &s, Some("other"))
                .unwrap_err()
                .contains("not on network other")
        );
        let mut labelled = s.clone();
        labelled.network = Some("web".into());
        assert!(
            target(&c, &labelled, Some("db"))
                .unwrap_err()
                .contains("only reads network db")
        );
    }

    #[test]
    fn compose_replicas_share_a_group() {
        let a = container(
            "a",
            &[
                ("com.docker.compose.project", "shop"),
                ("com.docker.compose.service", "web"),
            ],
        );
        let b = container(
            "b",
            &[
                ("com.docker.compose.project", "shop"),
                ("com.docker.compose.service", "web"),
            ],
        );
        assert_eq!(a.group(), b.group());
        assert_ne!(container("c", &[]).group(), container("d", &[]).group());
    }

    #[test]
    fn protection_labels_are_read_strictly() {
        use ployrix_gateway_config::Protection;
        let base = [
            ("ployrix.gateway.enable", "true"),
            ("ployrix.gateway.hosts", "a.lan"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut l = base.to_vec();
            l.extend_from_slice(extra);
            l
        };
        let s = site(&with(&[
            ("ployrix.gateway.protection", "standard"),
            ("ployrix.gateway.max_connections", "0"),
            ("ployrix.gateway.max_queue", "1000000"),
        ]));
        assert_eq!(
            (s.protection, s.max_connections, s.max_queue),
            (Some(Protection::Standard), Some(0), Some(1_000_000))
        );
        assert_eq!(site(&with(&[])).protection, None);
        assert!(
            bad(&with(&[("ployrix.gateway.protection", "max")]))
                .contains("off, standard or adaptive")
        );
        assert!(bad(&with(&[("ployrix.gateway.max_connections", "-1")])).contains("0 to 1000000"));
        assert!(bad(&with(&[("ployrix.gateway.max_queue", "1000001")])).contains("0 to 1000000"));
        assert!(bad(&with(&[("ployrix.gateway.max-connections", "5")])).contains("unknown label"));
    }

    #[test]
    fn security_label_takes_the_fixed_profiles() {
        use ployrix_gateway_config::SecurityProfile;
        let with = |v: &'static str| {
            vec![
                ("ployrix.gateway.enable", "true"),
                ("ployrix.gateway.hosts", "a.lan"),
                ("ployrix.gateway.security", v),
            ]
        };
        assert_eq!(
            site(&with("strict")).security,
            Some(SecurityProfile::Strict)
        );
        assert_eq!(
            site(&with("disabled")).security,
            Some(SecurityProfile::Disabled)
        );
        assert!(bad(&with("custom")).contains("disabled, standard or strict"));
        assert!(bad(&with("on")).contains("disabled, standard or strict"));
    }
}
