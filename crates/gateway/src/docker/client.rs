//! A read-only Docker Engine API client: the container list and the event
//! stream, over a Unix socket or TCP (with TLS and a client certificate, or
//! plain to a socket proxy on a private network). Only `GET` requests are
//! ever sent.

use super::labels::Container;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// API version the paths are pinned to (Docker Engine 20.10 and newer).
const API: &str = "/v1.41";
const MAX_LIST_BYTES: usize = 32 << 20;
const MAX_CONTAINERS: usize = 10_000;
const MAX_EVENT_LINE: usize = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(15);
/// Docker sends nothing on a quiet host; reconnecting after this long also
/// notices a half-open connection (the resync on reconnect costs one list).
const EVENT_IDLE: Duration = Duration::from_secs(120);

/// Where the Docker API is.
#[derive(Clone)]
pub enum Endpoint {
    Unix(PathBuf),
    Tcp {
        host: String,
        port: u16,
        tls: Option<Arc<rustls::ClientConfig>>,
    },
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Unix(p) => write!(f, "unix://{}", p.display()),
            Endpoint::Tcp { host, port, tls } => {
                let scheme = if tls.is_some() { "https" } else { "tcp" };
                write!(f, "{scheme}://{host}:{port}")
            }
        }
    }
}

/// Client certificate settings for `tcp://` endpoints.
#[derive(Debug, Clone, Default)]
pub struct TlsFiles {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

impl TlsFiles {
    fn any(&self) -> bool {
        self.ca.is_some() || self.cert.is_some() || self.key.is_some()
    }
}

/// Parses `unix:///var/run/docker.sock`, `tcp://host:port` (TLS when TLS
/// files are given).
pub fn endpoint(spec: &str, tls: &TlsFiles) -> Result<Endpoint, String> {
    if let Some(path) = spec.strip_prefix("unix://") {
        if tls.any() {
            return Err("--docker-tls-* go with a tcp:// endpoint".into());
        }
        let p = PathBuf::from(path);
        if !p.is_absolute() {
            return Err(format!("--docker {spec}: the socket path must be absolute"));
        }
        return Ok(Endpoint::Unix(p));
    }
    let shown = ployrix_gateway_config::without_credentials(spec);
    let rest = spec
        .strip_prefix("tcp://")
        .ok_or_else(|| format!("--docker {shown}: unix:///path or tcp://host:port"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = rest
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h.trim_matches(['[', ']']), p.parse::<u16>().ok()?)))
        .filter(|(h, p)| !h.is_empty() && *p != 0 && !h.contains('@'))
        .ok_or_else(|| format!("--docker {shown}: tcp://host:port"))?;
    let tls = if tls.any() {
        Some(Arc::new(tls_config(tls)?))
    } else {
        None
    };
    Ok(Endpoint::Tcp {
        host: host.to_owned(),
        port,
        tls,
    })
}

/// Parses `http://host:port` or `https://host:port` (a catalog's API);
/// https needs the CA that signed the server's certificate.
pub fn http_endpoint(spec: &str, ca: Option<PathBuf>) -> Result<Endpoint, String> {
    let shown = ployrix_gateway_config::without_credentials(spec);
    let (rest, tls) = if let Some(r) = spec.strip_prefix("https://") {
        let files = TlsFiles {
            ca: Some(ca.ok_or_else(|| format!("{shown}: https needs --catalog-tls-ca"))?),
            ..Default::default()
        };
        (r, Some(Arc::new(tls_config(&files)?)))
    } else if let Some(r) = spec.strip_prefix("http://") {
        if ca.is_some() {
            return Err("--catalog-tls-ca goes with an https:// address".into());
        }
        (r, None)
    } else {
        return Err(format!("{shown}: http://host:port or https://host:port"));
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = rest
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h.trim_matches(['[', ']']), p.parse::<u16>().ok()?)))
        .filter(|(h, p)| !h.is_empty() && *p != 0 && !h.contains(['/', '@', '?', '#']))
        .ok_or_else(|| format!("{shown}: give the host and port, as in http://127.0.0.1:8500"))?;
    Ok(Endpoint::Tcp {
        host: host.to_owned(),
        port,
        tls,
    })
}

fn tls_config(files: &TlsFiles) -> Result<rustls::ClientConfig, String> {
    let ca = files.ca.as_deref().ok_or(
        "--docker-tls-ca is required for TLS (the CA that signed the daemon's certificate)",
    )?;
    let mut roots = rustls::RootCertStore::empty();
    for c in read_certs(ca)? {
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);
    match (&files.cert, &files.key) {
        (Some(cert), Some(key)) => {
            let chain = read_certs(cert)?;
            let (pem, _) = crate::tls::read_pem_file(key, true)
                .map_err(|e| format!("{}: {e}", key.display()))?;
            let key = PrivateKeyDer::from_pem_slice(&pem)
                .map_err(|e| format!("{}: {e}", key.display()))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("client certificate: {e}"))
        }
        (None, None) => Ok(builder.with_no_client_auth()),
        _ => Err("--docker-tls-cert and --docker-tls-key go together".into()),
    }
}

/// The certificates of a PEM file, read as the data plane's are (a
/// regular file of bounded size).
fn read_certs(p: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let (pem, _) =
        crate::tls::read_pem_file(p, false).map_err(|e| format!("{}: {e}", p.display()))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", p.display()));
    }
    Ok(certs)
}

async fn handshake<IO>(io: IO) -> Result<SendRequest<Empty<Bytes>>, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("Docker API handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(send)
}

impl Endpoint {
    /// Plain TCP to an address outside loopback and private ranges.
    /// TCP without TLS, wherever it goes.
    pub fn is_plain(&self) -> bool {
        matches!(self, Endpoint::Tcp { tls: None, .. })
    }

    pub fn is_plain_remote(&self) -> bool {
        match self {
            Endpoint::Tcp {
                host, tls: None, ..
            } => match host.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => !(ip.is_loopback() || ip.is_private() || ip.is_link_local()),
                Ok(IpAddr::V6(ip)) => !(ip.is_loopback() || ip.is_unique_local()),
                // A name: a Compose service on an internal network, usually.
                Err(_) => {
                    host.contains('.') && !host.ends_with(".internal") && !host.ends_with(".local")
                }
            },
            _ => false,
        }
    }

    async fn connect(&self) -> Result<SendRequest<Empty<Bytes>>, String> {
        let fut = async {
            match self {
                Endpoint::Unix(p) => {
                    let s = tokio::net::UnixStream::connect(p)
                        .await
                        .map_err(|e| format!("{self}: {e}"))?;
                    handshake(s).await
                }
                Endpoint::Tcp { host, port, tls } => {
                    let s = tokio::net::TcpStream::connect((host.as_str(), *port))
                        .await
                        .map_err(|e| format!("{self}: {e}"))?;
                    match tls {
                        None => handshake(s).await,
                        Some(cfg) => {
                            let name = match host.parse::<IpAddr>() {
                                Ok(ip) => ServerName::IpAddress(ip.into()),
                                Err(_) => ServerName::try_from(host.clone())
                                    .map_err(|e| format!("{self}: {e}"))?,
                            };
                            let s = tokio_rustls::TlsConnector::from(cfg.clone())
                                .connect(name, s)
                                .await
                                .map_err(|e| format!("{self}: TLS: {e}"))?;
                            handshake(s).await
                        }
                    }
                }
            }
        };
        tokio::time::timeout(TIMEOUT, fut)
            .await
            .map_err(|_| format!("{self}: no answer in {} s", TIMEOUT.as_secs()))?
    }

    async fn get(&self, path: &str) -> Result<hyper::Response<hyper::body::Incoming>, String> {
        self.get_with(&format!("{API}{path}"), &[], false).await
    }

    /// `GET path` (no API prefix) with extra headers; JSON answer of at
    /// most 32 MiB. For catalogs reached over HTTP.
    pub async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        headers: &[(http::HeaderName, http::HeaderValue)],
    ) -> Result<T, String> {
        let resp = self.get_with(path, headers, true).await?;
        let body = tokio::time::timeout(
            TIMEOUT,
            Limited::new(resp.into_body(), MAX_LIST_BYTES).collect(),
        )
        .await
        .map_err(|_| format!("{self}: GET {path}: the answer took too long"))?
        .map_err(|e| format!("{self}: GET {path}: {e}"))?
        .to_bytes();
        serde_json::from_slice(&body).map_err(|e| format!("{self}: GET {path}: {e}"))
    }

    async fn get_with(
        &self,
        path: &str,
        headers: &[(http::HeaderName, http::HeaderValue)],
        named_host: bool,
    ) -> Result<hyper::Response<hyper::body::Incoming>, String> {
        let mut send = self.connect().await?;
        // The Engine API is asked as host `docker` (as the docker CLI does);
        // a catalog by its own name.
        let host = match self {
            _ if !named_host => "docker".to_owned(),
            Endpoint::Unix(_) => "localhost".to_owned(),
            Endpoint::Tcp { host, port, .. } if host.contains(':') => format!("[{host}]:{port}"),
            Endpoint::Tcp { host, port, .. } => format!("{host}:{port}"),
        };
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(http::header::HOST, host);
        for (k, v) in headers {
            req = req.header(k, v.clone());
        }
        let req = req.body(Empty::<Bytes>::new()).map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(TIMEOUT, send.send_request(req))
            .await
            .map_err(|_| format!("{self}: GET {path}: no answer in {} s", TIMEOUT.as_secs()))?
            .map_err(|e| format!("{self}: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = Limited::new(resp.into_body(), 4096)
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).trim().to_owned())
                .unwrap_or_default();
            return Err(format!("{self}: GET {path}: {status} {body}"));
        }
        Ok(resp)
    }

    async fn list(&self, path: &str, what: &str) -> Result<Bytes, String> {
        let resp = self.get(path).await?;
        Ok(tokio::time::timeout(
            TIMEOUT,
            Limited::new(resp.into_body(), MAX_LIST_BYTES).collect(),
        )
        .await
        .map_err(|_| format!("{self}: the {what} took too long"))?
        .map_err(|e| format!("{self}: {what}: {e}"))?
        .to_bytes())
    }

    /// Running containers.
    pub async fn containers(&self) -> Result<Vec<Container>, String> {
        parse_containers(&self.list("/containers/json", "container list").await?)
    }

    /// Swarm services (on a manager), each as one target: its virtual IP
    /// on each network it is attached to.
    pub async fn services(&self) -> Result<Vec<Container>, String> {
        let networks = self.list("/networks", "network list").await?;
        let services = self.list("/services", "service list").await?;
        parse_services(&services, &networks)
    }

    /// Calls `changed` for every event about containers or networks until
    /// the stream ends or fails.
    pub async fn events(&self, mut changed: impl FnMut()) -> Result<(), String> {
        // {"type":["container","network","service"]}, URL-encoded.
        let resp = self
            .get("/events?filters=%7B%22type%22%3A%5B%22container%22%2C%22network%22%2C%22service%22%5D%7D")
            .await?;
        let mut body = resp.into_body();
        let mut line = 0usize;
        loop {
            let frame = match tokio::time::timeout(EVENT_IDLE, body.frame()).await {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // Quiet: end the stream; the caller resyncs and reconnects.
                Err(_) => return Ok(()),
            };
            let frame = frame.map_err(|e| format!("{self}: event stream: {e}"))?;
            let Some(data) = frame.data_ref() else {
                continue;
            };
            for b in data.iter() {
                if *b == b'\n' {
                    line = 0;
                    changed();
                } else {
                    line += 1;
                    if line > MAX_EVENT_LINE {
                        return Err(format!("{self}: an event longer than 1 MiB"));
                    }
                }
            }
        }
        Err(format!("{self}: the event stream ended"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawContainer {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    created: i64,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    ports: Vec<RawPort>,
    #[serde(default)]
    network_settings: Option<RawNetworkSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawPort {
    private_port: u16,
    #[serde(rename = "Type", default)]
    kind: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNetworkSettings {
    #[serde(default)]
    networks: Option<BTreeMap<String, RawNetwork>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNetwork {
    #[serde(rename = "IPAddress", default)]
    ip_address: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    global_ipv6_address: String,
}

/// Parses `GET /containers/json`.
pub fn parse_containers(body: &[u8]) -> Result<Vec<Container>, String> {
    let raw: Vec<RawContainer> =
        serde_json::from_slice(body).map_err(|e| format!("container list: {e}"))?;
    if raw.len() > MAX_CONTAINERS {
        return Err(format!("more than {MAX_CONTAINERS} containers"));
    }
    Ok(raw
        .into_iter()
        .filter(|c| !c.id.is_empty() && c.id.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|c| {
            let mut ports: Vec<u16> = c
                .ports
                .iter()
                .filter(|p| p.kind == "tcp" && p.private_port != 0)
                .map(|p| p.private_port)
                .collect();
            ports.sort_unstable();
            ports.dedup();
            let networks = c
                .network_settings
                .and_then(|n| n.networks)
                .unwrap_or_default()
                .into_iter()
                .map(|(name, n)| {
                    let ip = n
                        .ip_address
                        .parse::<IpAddr>()
                        .ok()
                        .or_else(|| n.global_ipv6_address.parse().ok());
                    (name, ip)
                })
                .collect();
            Container {
                name: c
                    .names
                    .first()
                    .map(|n| n.trim_start_matches('/').to_owned())
                    .unwrap_or_else(|| c.id[..c.id.len().min(12)].to_owned()),
                id: c.id,
                created: c.created,
                labels: c.labels.unwrap_or_default(),
                networks,
                ports,
                group: None,
                dnsrr: false,
            }
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawService {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    spec: RawServiceSpec,
    #[serde(default)]
    endpoint: RawServiceEndpoint,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct RawServiceSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    endpoint_spec: Option<RawEndpointSpec>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct RawEndpointSpec {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    ports: Vec<RawServicePort>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawServicePort {
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    target_port: u16,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct RawServiceEndpoint {
    #[serde(rename = "VirtualIPs", default)]
    virtual_ips: Vec<RawVip>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawVip {
    #[serde(rename = "NetworkID", default)]
    network_id: String,
    #[serde(default)]
    addr: String,
}

#[derive(Deserialize)]
struct RawNetworkInfo {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Name", default)]
    name: String,
}

/// Seconds since 1970 of an RFC 3339 time (`2026-12-11T10:00:00.5Z`); 0
/// when it cannot be read (the service then sorts by name).
fn rfc3339_secs(t: &str) -> i64 {
    let num = |r: std::ops::Range<usize>| t.get(r).and_then(|s| s.parse::<i64>().ok());
    let (Some(y), Some(m), Some(d), Some(h), Some(mi), Some(s)) = (
        num(0..4),
        num(5..7),
        num(8..10),
        num(11..13),
        num(14..16),
        num(17..19),
    ) else {
        return 0;
    };
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + h * 3_600 + mi * 60 + s
}

/// Parses `GET /services` with `GET /networks` (network ids to names).
pub fn parse_services(services: &[u8], networks: &[u8]) -> Result<Vec<Container>, String> {
    let nets: Vec<RawNetworkInfo> =
        serde_json::from_slice(networks).map_err(|e| format!("network list: {e}"))?;
    let names: BTreeMap<String, String> = nets.into_iter().map(|n| (n.id, n.name)).collect();
    let raw: Vec<RawService> =
        serde_json::from_slice(services).map_err(|e| format!("service list: {e}"))?;
    if raw.len() > MAX_CONTAINERS {
        return Err(format!("more than {MAX_CONTAINERS} services"));
    }
    Ok(raw
        .into_iter()
        .filter(|s| {
            !s.id.is_empty() && s.id.len() <= 64 && s.id.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .map(|s| {
            let mut ports: Vec<u16> = s
                .spec
                .endpoint_spec
                .iter()
                .flat_map(|e| &e.ports)
                .filter(|p| p.protocol == "tcp" && p.target_port != 0)
                .map(|p| p.target_port)
                .collect();
            ports.sort_unstable();
            ports.dedup();
            let networks = s
                .endpoint
                .virtual_ips
                .iter()
                .filter_map(|v| {
                    let name = names.get(&v.network_id)?;
                    let ip = v.addr.split('/').next()?.parse::<IpAddr>().ok();
                    Some((name.clone(), ip))
                })
                .collect();
            Container {
                name: if s.spec.name.is_empty() {
                    s.id[..s.id.len().min(12)].to_owned()
                } else {
                    s.spec.name.clone()
                },
                created: rfc3339_secs(&s.created_at),
                labels: s.spec.labels.unwrap_or_default(),
                networks,
                ports,
                group: None,
                dnsrr: s
                    .spec
                    .endpoint_spec
                    .as_ref()
                    .is_some_and(|e| e.mode == "dnsrr"),
                // Distinct from container ids (hex): a service is its own group.
                id: format!("service-{}", s.id),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_parsed_strictly() {
        let none = TlsFiles::default();
        assert!(matches!(
            endpoint("unix:///var/run/docker.sock", &none),
            Ok(Endpoint::Unix(_))
        ));
        assert!(matches!(
            endpoint("tcp://socket-proxy:2375", &none),
            Ok(Endpoint::Tcp {
                port: 2375,
                tls: None,
                ..
            })
        ));
        assert!(matches!(
            endpoint("tcp://[::1]:2375", &none),
            Ok(Endpoint::Tcp { .. })
        ));
        for bad in [
            "unix://docker.sock",
            "http://x:1",
            "tcp://x",
            "tcp://:1",
            "tcp://x:0",
            "/var/run/docker.sock",
        ] {
            assert!(endpoint(bad, &none).is_err(), "{bad}");
        }
        let tls = TlsFiles {
            cert: Some("/c".into()),
            ..Default::default()
        };
        assert!(endpoint("unix:///s", &tls).unwrap_err().contains("tcp://"));
        assert!(
            endpoint("tcp://x:2376", &tls)
                .unwrap_err()
                .contains("--docker-tls-ca")
        );
    }

    /// An address stands in the messages and in the log.
    #[test]
    fn an_address_with_a_password_is_refused_and_not_repeated() {
        let none = TlsFiles::default();
        for given in [
            "tcp://me:s3cret@10.0.0.5:2375",
            "tcp://me:s3cret@10.0.0.5",
            "http://me:s3cret@10.0.0.5:2375",
            "tcp://10.0.0.5:2375/?token=s3cret",
        ] {
            let e = endpoint(given, &none).expect_err(given);
            assert!(!e.contains("s3cret"), "{e}");
        }
        for given in [
            "http://me:s3cret@10.0.0.5:8500",
            "https://me:s3cret@10.0.0.5:8500",
            "me:s3cret@10.0.0.5:8500",
            "http://10.0.0.5:8500/?token=s3cret",
            "10.0.0.5:8500?token=s3cret",
        ] {
            let e = http_endpoint(given, None).expect_err(given);
            assert!(!e.contains("s3cret"), "{e}");
        }
        // In a socket's path it is a letter like others.
        assert!(endpoint("unix:///run/a@b.sock", &none).is_ok());
    }

    #[test]
    fn the_container_list_is_read() {
        let body = br#"[
          {"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Names":["/shop-web-1"],"Created":1700000000,
           "Labels":{"ployrix.gateway.enable":"true"},
           "Ports":[{"PrivatePort":80,"Type":"tcp"},{"PrivatePort":80,"Type":"tcp","PublicPort":8080},{"PrivatePort":53,"Type":"udp"}],
           "NetworkSettings":{"Networks":{"web":{"IPAddress":"172.20.0.5"},"none":{"IPAddress":""},"v6":{"IPAddress":"","GlobalIPv6Address":"fd00::5"}}}},
          {"Id":"not hex","Names":["/x"]},
          {"Id":"bbbb","Labels":null,"NetworkSettings":null}
        ]"#;
        let cs = parse_containers(body).unwrap();
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].name, "shop-web-1");
        assert_eq!(cs[0].ports, [80]);
        assert_eq!(cs[0].networks["web"], Some(IpAddr::from([172, 20, 0, 5])));
        assert_eq!(cs[0].networks["none"], None);
        assert_eq!(cs[0].networks["v6"], Some("fd00::5".parse().unwrap()));
        assert_eq!(cs[1].name, "bbbb");
        assert!(parse_containers(b"{}").is_err());
    }

    #[test]
    fn the_service_list_is_read() {
        let networks = br#"[{"Id":"n1","Name":"web"},{"Id":"n2","Name":"ingress"}]"#;
        let services = br#"[
          {"ID":"svc1abc","CreatedAt":"2026-12-11T10:00:00.123456789Z",
           "Spec":{"Name":"shop_web","Labels":{"ployrix.gateway.enable":"true"},
                   "EndpointSpec":{"Ports":[{"Protocol":"tcp","TargetPort":8080},{"Protocol":"udp","TargetPort":53}]}},
           "Endpoint":{"VirtualIPs":[{"NetworkID":"n1","Addr":"10.0.1.5/24"},{"NetworkID":"gone","Addr":"10.9.0.2/24"}]}},
          {"ID":"bad id","Spec":{"Name":"x"}},
          {"ID":"svc2","Spec":{"Name":"dnsrr"},"Endpoint":{}}
        ]"#;
        let s = parse_services(services, networks).unwrap();
        assert_eq!(s.len(), 2);
        assert!(!s[0].dnsrr && !s[1].dnsrr);
        let dns =
            br#"[{"ID":"d1","Spec":{"Name":"d","EndpointSpec":{"Mode":"dnsrr"}},"Endpoint":{}}]"#;
        assert!(parse_services(dns, networks).unwrap()[0].dnsrr);
        assert_eq!(s[0].name, "shop_web");
        assert_eq!(s[0].id, "service-svc1abc");
        assert_eq!(s[0].ports, [8080]);
        assert_eq!(s[0].networks.len(), 1);
        assert_eq!(s[0].networks["web"], Some(IpAddr::from([10, 0, 1, 5])));
        assert_eq!(s[0].created, 1_796_983_200);
        assert!(s[1].networks.is_empty());
        assert_eq!(rfc3339_secs("2000-02-29T00:00:00Z"), 951_782_400);
        assert_eq!(rfc3339_secs("garbage"), 0);
    }
}
