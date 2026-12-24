//! The one outbound HTTPS client of the API Gateway module: JWKS and
//! discovery documents, token introspection and the OpenID Connect token
//! endpoint all go through [`Outbound::send`].
//!
//! Every call is bounded: HTTPS only, the host resolved once per call and
//! the connection made to the vetted address (no second lookup an attacker
//! could answer differently), loopback, private, link-local and other
//! non-public addresses refused unless the entry allows them, no
//! redirects, a body limit, and a deadline the caller sets. Nothing here
//! logs a request or response body (they carry tokens and secrets).

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

/// Largest `ca_bundle` file read.
const MAX_CA_BYTES: u64 = 1024 * 1024;
/// Addresses tried per call.
const MAX_ADDRESSES: usize = 4;

/// An `https://` URL taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl Target {
    /// `https://host[:port][/path][?query]` only.
    pub fn parse(url: &str) -> Result<Self, String> {
        ployrix_gateway_config::api_gateway::check_https_url(url)?;
        let uri: http::Uri = url.parse().map_err(|e| format!("does not parse: {e}"))?;
        if uri.scheme_str() != Some("https") {
            return Err("must start with https://".into());
        }
        let host = uri.host().ok_or("needs a host")?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned();
        Ok(Self {
            host,
            port: uri.port_u16().unwrap_or(443),
            path_and_query: uri
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned()),
        })
    }

    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// One request.
#[derive(Debug)]
pub struct OutRequest<'a> {
    pub method: Method,
    pub target: &'a Target,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Option<Bytes>,
    /// Longest response body read.
    pub max_body: usize,
}

/// The TLS trust and address policy of one provider.
#[derive(Debug)]
pub struct Outbound {
    /// Rebuilt from `ca_bundle` by [`Outbound::reload_ca`], so a rotated
    /// private CA is picked up without a new document.
    tls: ArcSwap<rustls::ClientConfig>,
    ca_bundle: Option<PathBuf>,
    allow_private: bool,
    /// Whether the servers speak HTTP (named in the TLS handshake).
    http: bool,
}

impl Outbound {
    /// Reads `ca_bundle` (the control path, never per request).
    pub fn new(ca_bundle: Option<&std::path::Path>, allow_private: bool) -> Result<Self, String> {
        Self::with(ca_bundle, allow_private, true)
    }

    fn with(
        ca_bundle: Option<&std::path::Path>,
        allow_private: bool,
        http: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            tls: ArcSwap::new(tls_config(ca_bundle, http)?),
            ca_bundle: ca_bundle.map(std::path::Path::to_path_buf),
            allow_private,
            http,
        })
    }

    /// For servers that do not speak HTTP (LDAP): no protocol is named in
    /// the TLS handshake, and private addresses are allowed, as such a
    /// server is nearly always on one.
    pub fn without_http(ca_bundle: Option<&std::path::Path>) -> Result<Self, String> {
        Self::with(ca_bundle, true, false)
    }

    /// A TCP connection to `host`. `readable`: what is sent will not be
    /// encrypted, so it is refused when an address of the host is public.
    pub(crate) async fn dial(
        &self,
        host: &str,
        port: u16,
        readable: bool,
    ) -> Result<Box<dyn Io>, String> {
        let t = Target {
            host: host.to_owned(),
            port,
            path_and_query: String::new(),
        };
        let addrs = self.addresses(&t).await?;
        if readable && let Some(a) = addrs.iter().find(|a| is_public(a.ip())) {
            return Err(format!(
                "{host} resolves to the public address {}; passwords go there only encrypted",
                a.ip()
            ));
        }
        let mut last = String::from("no address");
        for addr in addrs {
            match tokio::time::timeout(DIAL_WAIT, tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(Box::new(tcp));
                }
                Ok(Err(e)) => last = format!("connect {addr}: {e}"),
                Err(_) => last = format!("connect {addr}: timed out"),
            }
        }
        Err(last)
    }

    /// `io` in TLS, the server's certificate checked against `host`.
    pub(crate) async fn secure(&self, io: Box<dyn Io>, host: &str) -> Result<Box<dyn Io>, String> {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|e| format!("server name {host}: {e}"))?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.load_full())
            .connect(name, io)
            .await
            .map_err(|e| format!("TLS with {host}: {e}"))?;
        Ok(Box::new(tls))
    }

    /// Reads `ca_bundle` again (bounded, off the async threads). When it
    /// cannot be read or has no certificate, the previous trust stays and
    /// the problem is logged.
    pub async fn reload_ca(&self, who: &str) {
        let Some(path) = self.ca_bundle.clone() else {
            return;
        };
        let http = self.http;
        let built = tokio::task::spawn_blocking(move || tls_config(Some(&path), http))
            .await
            .unwrap_or_else(|e| Err(format!("reading the CA bundle failed: {e}")));
        match built {
            Ok(cfg) => self.tls.store(cfg),
            Err(e) => {
                tracing::warn!(provider = %who, error = %e, "CA bundle not reloaded; keeping the previous roots");
            }
        }
    }

    /// Sends `req` to the first vetted address that answers; the status
    /// and the body (at most `max_body` bytes). The caller bounds the
    /// time.
    pub async fn send(&self, req: &OutRequest<'_>) -> Result<(StatusCode, Bytes), String> {
        let addrs = self.addresses(req.target).await?;
        let mut last = String::from("no address");
        for addr in addrs {
            match self.send_to(addr, req).await {
                Ok(r) => return Ok(r),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// The host's addresses, refused as a whole when one of them is not
    /// public (unless allowed).
    async fn addresses(&self, t: &Target) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> = match t.host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, t.port)],
            Err(_) => tokio::net::lookup_host((t.host.as_str(), t.port))
                .await
                .map_err(|e| format!("cannot resolve {}: {e}", t.host))?
                .take(16)
                .collect(),
        };
        if addrs.is_empty() {
            return Err(format!("{} has no address", t.host));
        }
        if !self.allow_private
            && let Some(a) = addrs.iter().find(|a| !is_public(a.ip()))
        {
            return Err(format!(
                "{} resolves to the non-public address {}; set allow_private_addresses to allow it",
                t.host,
                a.ip()
            ));
        }
        Ok(addrs.into_iter().take(MAX_ADDRESSES).collect())
    }

    async fn send_to(
        &self,
        addr: SocketAddr,
        req: &OutRequest<'_>,
    ) -> Result<(StatusCode, Bytes), String> {
        let t = req.target;
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(t.host.clone())
            .map_err(|e| format!("server name {}: {e}", t.host))?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.load_full())
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS with {}: {e}", t.host))?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| format!("HTTP with {}: {e}", t.host))?;
        let conn = tokio::spawn(conn);
        let mut builder = http::Request::builder()
            .method(req.method.clone())
            .uri(t.path_and_query.as_str())
            .header(http::header::HOST, t.authority())
            .header(
                http::header::USER_AGENT,
                concat!("ployrix-gateway/", env!("CARGO_PKG_VERSION")),
            );
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        let http_req = builder
            .body(Full::new(req.body.clone().unwrap_or_default()))
            .map_err(|e| e.to_string())?;
        let result = async {
            let resp = send
                .send_request(http_req)
                .await
                .map_err(|e| format!("request to {}: {e}", t.host))?;
            let status = resp.status();
            // Redirects are not followed: an endpoint that moved is a
            // change of the document, not of a response.
            let body = Limited::new(resp.into_body(), req.max_body)
                .collect()
                .await
                .map_err(|e| {
                    format!(
                        "reading the answer of {}: {e} (limit {} bytes)",
                        t.host, req.max_body
                    )
                })?
                .to_bytes();
            Ok((status, body))
        }
        .await;
        conn.abort();
        result
    }
}

/// Why [`Outbound::open`] got no answer, and whether the request can have
/// reached the server (a caller that must not repeat billable requests
/// retries only [`OpenError::NotSent`]).
#[derive(Debug)]
pub enum OpenError {
    /// Nothing was sent: no address, refused, connection or TLS failed,
    /// or the connection timed out.
    NotSent(String),
    /// The request may have been received: the connection broke or the
    /// answer's headers did not come in time.
    Sent(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(e) | Self::Sent(e) => f.write_str(e),
        }
    }
}

/// The task driving an opened connection; dropping it closes the
/// connection at once (a client that went away stops the server's work).
#[derive(Debug)]
pub struct ConnGuard(tokio::task::JoinHandle<()>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An answer whose body is still to be read.
#[derive(Debug)]
pub struct Opened {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: hyper::body::Incoming,
    pub conn: ConnGuard,
}

/// Where [`Outbound::open`] sends a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub target: Target,
    /// `http://`: only to non-public addresses (checked per connection).
    pub plain: bool,
}

impl Endpoint {
    /// `https://…`, or `http://…` (see [`Endpoint::plain`]).
    pub fn parse(url: &str) -> Result<Self, String> {
        match url.strip_prefix("http://") {
            Some(rest) => Ok(Self {
                target: Target::parse(&format!("https://{rest}"))?,
                plain: true,
            }),
            None => Ok(Self {
                target: Target::parse(url)?,
                plain: false,
            }),
        }
    }

    /// The same server with `path_and_query` appended to the base path.
    pub fn join(&self, path_and_query: &str) -> Self {
        let mut e = self.clone();
        let base = e.target.path_and_query.trim_end_matches('/');
        e.target.path_and_query = format!("{base}{path_and_query}");
        e
    }
}

impl Outbound {
    /// Sends one request and returns the answer as soon as its headers
    /// arrived; the body streams from [`Opened::body`] while
    /// [`Opened::conn`] is kept. `connect` bounds the TCP and TLS set-up,
    /// `first_byte` the wait for the answer's headers. A plain-HTTP
    /// endpoint is refused unless every address of the host is non-public
    /// (no credential in clear text to the internet).
    pub async fn open(
        &self,
        to: &Endpoint,
        method: Method,
        headers: &[(HeaderName, HeaderValue)],
        body: Bytes,
        connect: std::time::Duration,
        first_byte: std::time::Duration,
    ) -> Result<Opened, OpenError> {
        let t = &to.target;
        let addrs = self.addresses(t).await.map_err(OpenError::NotSent)?;
        if to.plain
            && let Some(a) = addrs.iter().find(|a| is_public(a.ip()))
        {
            return Err(OpenError::NotSent(format!(
                "{} resolves to the public address {}; http:// is only for local servers",
                t.host,
                a.ip()
            )));
        }
        let mut last = OpenError::NotSent("no address".into());
        for addr in addrs {
            let io = match tokio::time::timeout(connect, self.connect(addr, t, to.plain)).await {
                Ok(Ok(io)) => io,
                Ok(Err(e)) => {
                    last = OpenError::NotSent(e);
                    continue;
                }
                Err(_) => {
                    last = OpenError::NotSent(format!("connect {addr}: timed out"));
                    continue;
                }
            };
            let (mut send, conn) = match tokio::time::timeout(
                connect,
                hyper::client::conn::http1::handshake(io),
            )
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return Err(OpenError::NotSent(format!("HTTP with {}: {e}", t.host))),
                Err(_) => {
                    return Err(OpenError::NotSent(format!(
                        "HTTP with {}: timed out",
                        t.host
                    )));
                }
            };
            let guard = ConnGuard(tokio::spawn(async move {
                let _ = conn.await;
            }));
            let mut builder = http::Request::builder()
                .method(method.clone())
                .uri(t.path_and_query.as_str())
                .header(http::header::HOST, t.authority())
                .header(
                    http::header::USER_AGENT,
                    concat!("ployrix-gateway/", env!("CARGO_PKG_VERSION")),
                );
            for (k, v) in headers {
                builder = builder.header(k, v);
            }
            let req = builder
                .body(Full::new(body.clone()))
                .map_err(|e| OpenError::NotSent(e.to_string()))?;
            let resp = match tokio::time::timeout(first_byte, send.try_send_request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(mut e)) => {
                    // Not sent only when hyper hands the request back: it
                    // gives it back only when nothing of it was written.
                    // Anything else may have reached the server.
                    let unsent = e.take_message().is_some();
                    let e = e.into_error();
                    return Err(if unsent {
                        OpenError::NotSent(format!("request to {}: {e}", t.host))
                    } else {
                        OpenError::Sent(format!("request to {}: {e}", t.host))
                    });
                }
                Err(_) => {
                    return Err(OpenError::Sent(format!(
                        "{} sent no answer within {} ms",
                        t.host,
                        first_byte.as_millis()
                    )));
                }
            };
            let (parts, body) = resp.into_parts();
            return Ok(Opened {
                status: parts.status,
                headers: parts.headers,
                body,
                conn: guard,
            });
        }
        Err(last)
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        t: &Target,
        plain: bool,
    ) -> Result<TokioIo<Box<dyn Io>>, String> {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);
        if plain {
            return Ok(TokioIo::new(Box::new(tcp)));
        }
        let name = rustls::pki_types::ServerName::try_from(t.host.clone())
            .map_err(|e| format!("server name {}: {e}", t.host))?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.load_full())
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS with {}: {e}", t.host))?;
        Ok(TokioIo::new(Box::new(tls)))
    }
}

/// A connection, plain or TLS.
pub(crate) trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}

/// The TLS client: only `ca_bundle`'s roots when given, the system's
/// otherwise.
fn tls_config(
    ca_bundle: Option<&std::path::Path>,
    http: bool,
) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?;
    let mut cfg = match ca_bundle {
        Some(p) => {
            // A regular file of bounded size, checked on the open file
            // (a FIFO or a device there never holds the reader).
            let (pem, _) =
                crate::tls::read_pem_file(p, false).map_err(|e| format!("{}: {e}", p.display()))?;
            if pem.len() as u64 > MAX_CA_BYTES {
                return Err(format!("{}: larger than {MAX_CA_BYTES} bytes", p.display()));
            }
            let mut roots = rustls::RootCertStore::empty();
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("{}: {e}", p.display()))?;
            if certs.is_empty() {
                return Err(format!("{}: no certificate", p.display()));
            }
            for c in certs {
                roots.add(c).map_err(|e| format!("{}: {e}", p.display()))?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        None => {
            use rustls_platform_verifier::BuilderVerifierExt;
            builder
                .with_platform_verifier()
                .map_err(|e| format!("system roots: {e}"))?
                .with_no_client_auth()
        }
    };
    if http {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

/// Longest wait for one address to accept a connection, so that another
/// of the host's addresses gets its turn.
const DIAL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether `ip` is a public unicast address (not loopback, private,
/// shared, link-local, documentation, benchmarking, multicast, reserved,
/// unspecified, unique-local or a NAT64/IPv4-compatible form of those).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96: the embedded IPv4
            // address decides (DNS64 answers for public hosts are fine).
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) {
                let o = v6.octets();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[12], o[13], o[14], o[15],
                )));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // unique-local fc00::/7, link-local fe80::/10, site-local
                // fec0::/10
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                // documentation 2001:db8::/32, Teredo 2001::/32
                || (s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0))
                // 6to4 2002::/16 (embeds any IPv4 address, relays included)
                || s[0] == 0x2002
                // NAT64 local-use 64:ff9b:1::/48
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1)
                // discard-only 100::/64
                || (s[0] == 0x0100 && s[1..4].iter().all(|x| *x == 0))
                || s[..6].iter().all(|x| *x == 0))
        }
    }
}

/// `application/x-www-form-urlencoded` of one value (RFC 3986 unreserved
/// characters kept, everything else percent-encoded).
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A form body from name/value pairs.
pub fn form(pairs: &[(&str, &str)]) -> Bytes {
    let body: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect();
    Bytes::from(body.join("&"))
}

/// `Authorization: Basic` for an OAuth client (RFC 6749 §2.3.1: id and
/// secret form-encoded first).
pub fn client_basic(client_id: &str, secret: &str) -> Result<HeaderValue, String> {
    use base64::Engine as _;
    let raw = format!("{}:{}", form_encode(client_id), form_encode(secret));
    let mut v = HeaderValue::try_from(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    ))
    .map_err(|e| e.to_string())?;
    v.set_sensitive(true);
    Ok(v)
}

/// A secret in memory: wiped when the last user lets go of it.
pub type Secret = Arc<zeroize::Zeroizing<String>>;

/// A secret read from a file: bounded, trimmed of the line end, kept for
/// a minute so a rotated file is picked up without a new document.
#[derive(Default)]
pub struct SecretFile {
    cached: std::sync::Mutex<Option<(std::time::Instant, Secret)>>,
}

impl std::fmt::Debug for SecretFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretFile(***)")
    }
}

/// Largest secret file read.
const MAX_SECRET_BYTES: u64 = 4_096;
/// How long a read secret is used before the file is read again.
const SECRET_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl SecretFile {
    pub async fn get(&self, path: &std::path::Path) -> Result<Secret, String> {
        if let Some((at, s)) = self
            .cached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            && at.elapsed() < SECRET_TTL
        {
            return Ok(s.clone());
        }
        let p = path.to_path_buf();
        let read = tokio::task::spawn_blocking(move || read_secret(&p))
            .await
            .map_err(|e| format!("reading the secret failed: {e}"))??;
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((std::time::Instant::now(), read.clone()));
        Ok(read)
    }
}

/// Reads a file that holds a secret: opened without following a link
/// (`O_NOFOLLOW`; `O_NONBLOCK` so a FIFO cannot hold the reader), only a
/// regular file with no permission for group or others (0600 or 0400) is
/// read, at most `max` bytes. The checks are made on the opened file, so
/// the file cannot be swapped between check and read. The bytes are wiped
/// when dropped, and the buffer never moves while it is filled.
pub(crate) fn read_private_file(
    path: &std::path::Path,
    max: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::Read as _;
    let shown = path.display();
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return format!("{shown}: is a symbolic link (not followed for secrets)");
        }
        format!("{shown}: {e}")
    })?;
    let meta = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown}: not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{shown}: readable or writable by other accounts (mode {mode:o}); use 0600 or 0400"
            ));
        }
    }
    if meta.len() > max {
        return Err(format!("{shown}: larger than {max} bytes"));
    }
    let room = usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX);
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(room));
    f.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{shown}: {e}"))?;
    if buf.len() as u64 > max {
        return Err(format!("{shown}: larger than {max} bytes"));
    }
    Ok(buf)
}

fn read_secret(path: &std::path::Path) -> Result<Secret, String> {
    let buf = read_private_file(path, MAX_SECRET_BYTES)?;
    let buf = std::str::from_utf8(&buf).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let s = buf.trim_end_matches(['\r', '\n']);
    if s.is_empty() {
        return Err(format!("{}: empty", path.display()));
    }
    Ok(Arc::new(zeroize::Zeroizing::new(s.to_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_are_percent_encoded() {
        assert_eq!(form_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(
            &form(&[("token", "x+y"), ("hint", "access_token")])[..],
            b"token=x%2By&hint=access_token"
        );
        let v = client_basic("my client", "s:e").unwrap();
        assert!(v.is_sensitive());
        assert_eq!(v, "Basic bXklMjBjbGllbnQ6cyUzQWU=");
    }

    #[test]
    fn targets_are_https_only() {
        let t = Target::parse("https://idp.test:8443/a/b?c=1").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("idp.test", 8443));
        assert_eq!(t.path_and_query, "/a/b?c=1");
        assert!(Target::parse("http://idp.test/").is_err());
        assert!(Target::parse("https://user@idp.test/").is_err());
        assert_eq!(Target::parse("https://[::1]/").unwrap().host, "::1");
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_must_be_private_regular_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "pgw-secret-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &std::path::Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let file = dir.join("secret");
        std::fs::write(&file, "s3cret\n").unwrap();
        mode(&file, 0o600);
        assert_eq!(read_secret(&file).expect("0600").as_str(), "s3cret");
        mode(&file, 0o400);
        assert!(read_secret(&file).is_ok(), "0400");
        for m in [0o644, 0o640, 0o604, 0o660] {
            mode(&file, m);
            let e = read_secret(&file).expect_err("readable by others");
            assert!(e.contains("readable"), "{m:o}: {e}");
        }
        mode(&file, 0o600);
        // A link is not followed, even to a private file.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_secret(&link).is_err(), "symlink");
        // Not a regular file.
        assert!(read_secret(&dir).is_err(), "directory");
        // Too large.
        let big = dir.join("big");
        std::fs::write(&big, vec![b'a'; 5_000]).unwrap();
        mode(&big, 0o600);
        assert!(read_secret(&big).is_err(), "too large");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
