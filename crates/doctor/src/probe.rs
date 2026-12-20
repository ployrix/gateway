//! The one way Doctor talks to a site: a vetted, pinned address (see
//! [`crate::net`]), a deadline on every step, a cap on every body, no
//! proxies, no cookies kept, and redirects followed by the caller one hop
//! at a time so each new host is vetted again.
//!
//! Requests are `GET` with no credentials. Certificate facts that need a
//! connection the system roots would refuse (an expired certificate, a
//! missing intermediate) come from a handshake that records the
//! certificate and is then closed: no request is ever sent over it.

use crate::net::{Pinned, Refused, Resolve};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Request, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Bounds of a probe run.
#[derive(Debug, Clone)]
pub struct Limits {
    /// TCP connect.
    pub connect: Duration,
    /// Handshake, request and response headers, each.
    pub step: Duration,
    /// Everything for one domain.
    pub domain: Duration,
    /// Largest page body read; more is not read.
    pub max_body: usize,
    pub max_redirects: usize,
    /// Static resources of the page checked for their cache lifetime.
    pub max_resources: usize,
    /// Domains probed at once.
    pub concurrency: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            step: Duration::from_secs(10),
            domain: Duration::from_secs(45),
            max_body: 2 * 1024 * 1024,
            max_redirects: 5,
            max_resources: 5,
            concurrency: 4,
        }
    }
}

/// A URL Doctor may request: http(s), a host, a port, a path with query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Starts with `/`; plain visible ASCII only.
    pub path: String,
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(f, "{scheme}://{host}:{}{}", self.port, self.path)
    }
}

/// Default ports, so tests can serve "port 80/443" on free ports.
#[derive(Debug, Clone, Copy)]
pub struct Ports {
    pub http: u16,
    pub https: u16,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            http: 80,
            https: 443,
        }
    }
}

fn plain_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 2048 && p.bytes().all(|b| b.is_ascii_graphic())
}

impl Url {
    pub fn new(https: bool, host: &str, ports: Ports, path: &str) -> Self {
        Self {
            https,
            host: host.to_ascii_lowercase(),
            port: if https { ports.https } else { ports.http },
            path: path.to_owned(),
        }
    }

    /// Resolves a `Location` (or a resource reference) against `self`.
    /// Only http and https, no user information, plain characters.
    pub fn join(&self, loc: &str, ports: Ports) -> Result<Url, String> {
        let loc = loc.trim();
        if loc.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err("not a plain URL".into());
        }
        let (https, rest) = if let Some(r) = loc.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = loc.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = loc.strip_prefix("//") {
            (self.https, r)
        } else if loc.starts_with('/') {
            let path = loc.split('#').next().unwrap_or("/");
            return plain_path(path)
                .then(|| Url {
                    path: path.to_owned(),
                    ..self.clone()
                })
                .ok_or_else(|| "invalid path".to_owned());
        } else if loc.contains(':') && loc.split(':').next().is_some_and(|s| !s.contains('/')) {
            return Err(format!(
                "scheme {} is not followed",
                loc.split(':').next().unwrap_or("")
            ));
        } else {
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = &base[..base.rfind('/').map_or(1, |i| i + 1)];
            let path = format!("{dir}{}", loc.split('#').next().unwrap_or(""));
            return plain_path(&path)
                .then(|| Url {
                    path,
                    ..self.clone()
                })
                .ok_or_else(|| "invalid path".to_owned());
        };
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("a URL with credentials".into());
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or("unclosed [")?;
            (h.to_owned(), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p)),
                None => (authority.to_owned(), None),
            }
        };
        let port = match port {
            None | Some("") => {
                if https {
                    ports.https
                } else {
                    ports.http
                }
            }
            Some(p) => p.parse().map_err(|_| "invalid port".to_owned())?,
        };
        let host = host.to_ascii_lowercase();
        if host.parse::<IpAddr>().is_err() && !ployrix_gateway_config::is_dns_name(&host) {
            return Err("invalid host name".into());
        }
        let mut path = path.split('#').next().unwrap_or("/").to_owned();
        if path.starts_with('?') {
            path.insert(0, '/');
        }
        if path.is_empty() {
            path.push('/');
        }
        if !plain_path(&path) {
            return Err("invalid path".into());
        }
        Ok(Url {
            https,
            host,
            port,
            path,
        })
    }
}

/// What a TLS handshake showed.
#[derive(Debug, Clone, Default)]
pub struct TlsFacts {
    pub version: Option<String>,
    pub alpn: Option<String>,
    pub chain: Vec<CertificateDer<'static>>,
}

/// A response's head and (bounded) body.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// The body was longer than the cap; `body` holds the first part.
    pub truncated: bool,
    /// From sending the request to the response head.
    pub ttfb: Duration,
    pub http2: bool,
}

/// Accepts any certificate and records nothing itself: used only to read
/// what a server presents (version support, an invalid chain's expiry).
/// The connection is closed after the handshake; no request travels over
/// it.
#[derive(Debug)]
struct Inspect(Arc<CryptoProvider>);

impl ServerCertVerifier for Inspect {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Which handshake to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    /// System (webpki) roots plus `--ca-bundle`, ALPN h2 and http/1.1.
    Verified,
    /// Any certificate, only to read it.
    Inspect,
    /// Any certificate, TLS 1.2 only.
    Tls12,
    /// Any certificate, TLS 1.3 only.
    Tls13,
}

/// Talks to sites within the [`Limits`].
#[derive(Debug, Clone)]
pub struct Client {
    pub limits: Limits,
    pub ports: Ports,
    provider: Arc<CryptoProvider>,
    roots: Arc<RootCertStore>,
}

const USER_AGENT: &str = concat!("ployrix-doctor/", env!("CARGO_PKG_VERSION"));

impl Client {
    /// `extra_roots`: PEM certificates trusted besides the public roots (a
    /// private CA, or a test's).
    pub fn new(limits: Limits, ports: Ports, extra_roots: &[CertificateDer<'static>]) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for r in extra_roots {
            // A certificate the store cannot use is skipped; the probe
            // then reports the chain as not trusted.
            let _ = roots.add(r.clone());
        }
        #[allow(deprecated)] // ring: the provider the rest of the gateway uses
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Self {
            limits,
            ports,
            provider,
            roots: Arc::new(roots),
        }
    }

    fn tls_config(&self, mode: Handshake) -> Result<ClientConfig, String> {
        let versions: &[&'static rustls::SupportedProtocolVersion] = match mode {
            Handshake::Tls12 => &[&rustls::version::TLS12],
            Handshake::Tls13 => &[&rustls::version::TLS13],
            Handshake::Verified | Handshake::Inspect => rustls::DEFAULT_VERSIONS,
        };
        let b = ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?;
        let mut c = if mode == Handshake::Verified {
            b.with_root_certificates(self.roots.clone())
                .with_no_client_auth()
        } else {
            b.dangerous()
                .with_custom_certificate_verifier(Arc::new(Inspect(self.provider.clone())))
                .with_no_client_auth()
        };
        c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(c)
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, String> {
        tokio::time::timeout(self.limits.connect, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                format!(
                    "{addr}: no connection in {} s",
                    self.limits.connect.as_secs()
                )
            })?
            .map_err(|e| format!("{addr}: {e}"))
    }

    /// A TLS handshake with `host` at `addr`.
    pub async fn handshake(
        &self,
        addr: SocketAddr,
        host: &str,
        mode: Handshake,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, TlsFacts), String> {
        let tcp = self.connect(addr).await?;
        let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(self.tls_config(mode)?));
        let tls = tokio::time::timeout(self.limits.step, connector.connect(name, tcp))
            .await
            .map_err(|_| format!("no TLS handshake in {} s", self.limits.step.as_secs()))?
            .map_err(|e| e.to_string())?;
        let (_, conn) = tls.get_ref();
        let facts = TlsFacts {
            version: conn.protocol_version().map(|v| format!("{v:?}")),
            alpn: conn
                .alpn_protocol()
                .map(|a| String::from_utf8_lossy(a).into_owned()),
            chain: conn
                .peer_certificates()
                .map(<[_]>::to_vec)
                .unwrap_or_default(),
        };
        Ok((tls, facts))
    }

    /// `GET url` at the pinned address of its host, verified TLS for
    /// https. `compressed` asks for gzip, br and zstd (the body is then
    /// not decoded: callers only read its headers).
    pub async fn get<R: Resolve>(
        &self,
        dns: &Pinned<R>,
        url: &Url,
        compressed: bool,
        read_body: bool,
    ) -> Result<(Response, Option<TlsFacts>), String> {
        let addrs = dns
            .vet(&url.host)
            .await
            .map_err(|e: Refused| e.to_string())?;
        let addr = SocketAddr::new(addrs[0], url.port);
        if url.https {
            let (tls, facts) = self.handshake(addr, &url.host, Handshake::Verified).await?;
            let h2 = facts.alpn.as_deref() == Some("h2");
            let r = self.request(tls, h2, url, compressed, read_body).await?;
            Ok((r, Some(facts)))
        } else {
            let tcp = self.connect(addr).await?;
            Ok((
                self.request(tcp, false, url, compressed, read_body).await?,
                None,
            ))
        }
    }

    async fn request<S>(
        &self,
        stream: S,
        h2: bool,
        url: &Url,
        compressed: bool,
        read_body: bool,
    ) -> Result<Response, String>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let step = self.limits.step;
        let authority = if (url.https && url.port == 443) || (!url.https && url.port == 80) {
            url.host.clone()
        } else {
            format!("{}:{}", url.host, url.port)
        };
        let mut b = Request::builder()
            .method(http::Method::GET)
            .header(header::USER_AGENT, USER_AGENT)
            .header(header::ACCEPT, "text/html,*/*;q=0.8")
            .header(
                header::ACCEPT_ENCODING,
                if compressed {
                    "gzip, br, zstd"
                } else {
                    "identity"
                },
            );
        let started = Instant::now();
        let resp = if h2 {
            let uri = format!("https://{authority}{}", url.path);
            let req = b
                .uri(uri)
                .body(Empty::<Bytes>::new())
                .map_err(|e| e.to_string())?;
            let (mut send, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(step, send.send_request(req)).await
        } else {
            b = b
                .header(header::HOST, authority)
                .header(header::CONNECTION, "close");
            let req = b
                .uri(url.path.as_str())
                .body(Empty::<Bytes>::new())
                .map_err(|e| e.to_string())?;
            let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(step, send.send_request(req)).await
        }
        .map_err(|_| format!("no response head in {} s", step.as_secs()))?
        .map_err(|e| e.to_string())?;
        let ttfb = started.elapsed();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let mut body = BytesMut::new();
        let mut truncated = false;
        if read_body {
            let mut b = resp.into_body();
            let deadline = tokio::time::Instant::now() + step;
            loop {
                let frame = match tokio::time::timeout_at(deadline, b.frame()).await {
                    Err(_) => {
                        truncated = true;
                        break;
                    }
                    Ok(None) => break,
                    Ok(Some(Err(e))) => return Err(e.to_string()),
                    Ok(Some(Ok(f))) => f,
                };
                if let Ok(data) = frame.into_data() {
                    let room = self.limits.max_body - body.len();
                    if data.len() > room {
                        body.extend_from_slice(&data[..room]);
                        truncated = true;
                        break;
                    }
                    body.extend_from_slice(&data);
                }
            }
        }
        Ok(Response {
            status,
            headers,
            body: body.freeze(),
            truncated,
            ttfb,
            http2: h2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_resolved_and_limited() {
        let p = Ports::default();
        let base = Url::new(true, "a.example.com", p, "/dir/page?x=1");
        assert_eq!(base.join("/x", p).expect("abs").path, "/x");
        assert_eq!(base.join("y.css", p).expect("rel").path, "/dir/y.css");
        let u = base
            .join("http://B.example.com:8080/p#frag", p)
            .expect("url");
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.path.as_str()),
            (false, "b.example.com", 8080, "/p")
        );
        assert_eq!(
            base.join("//cdn.example.com/a.js", p)
                .expect("proto-relative")
                .host,
            "cdn.example.com"
        );
        assert!(
            base.join("https://user:pw@evil.example.com/", p).is_err(),
            "credentials"
        );
        assert!(base.join("file:///etc/passwd", p).is_err());
        assert!(base.join("javascript:alert(1)", p).is_err());
        assert!(base.join("/a b", p).is_err());
        let ip = base
            .join("http://169.254.169.254/latest", p)
            .expect("literal parses");
        assert_eq!(ip.host, "169.254.169.254", "vetted later, refused there");
    }
}
