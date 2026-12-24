//! Outbound HTTPS GET for the panel's own lookups (breached passwords,
//! release manifests and files): one request per connection, a deadline,
//! a body limit, no proxies, webpki roots. Redirects are not followed,
//! except by [`get_following`] (release downloads), which decides every
//! one of them itself.
//!
//! URLs are https, or http to this machine only; no credentials, query or
//! fragment, and only plain characters, so nothing in them can change the
//! request line or a header.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::guard::Resolver;

/// Where requests go: scheme, host, port and a base path ending in `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Ends in `/`; a request path is appended to it.
    pub path: String,
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(
            f,
            "{}://{host}:{}{}",
            if self.tls { "https" } else { "http" },
            self.port,
            self.path
        )
    }
}

/// The TLS client: webpki roots, TLS 1.2+ (rustls' safe defaults).
pub fn client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)] // ring: the provider the rest of the panel uses
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        // Fails only for a provider without a TLS 1.2 or 1.3 cipher suite.
        .expect("ring has the cipher suites of TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Parses a base URL; `what` names the setting in errors.
pub fn parse(url: &str, what: &str) -> Result<Endpoint, String> {
    let bad = |why: &str| Err(format!("{what}: {why}"));
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return bad("use an https:// URL");
    };
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]".contains(&b))
    {
        return bad("no credentials, query, fragment or special characters in the URL");
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((h, after)) = v6.split_once(']') else {
            return bad("unclosed [ in the host");
        };
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return bad("text after the host"),
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() {
        return bad("no host");
    }
    let port = match port {
        None => {
            if tls {
                443
            } else {
                80
            }
        }
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 => n,
            _ => return bad("invalid port"),
        },
    };
    if !tls && !loopback(&host) {
        return bad("plain http:// only to a service on this machine");
    }
    if tls && ServerName::try_from(host.clone()).is_err() {
        return bad("invalid host name");
    }
    if path.split('/').any(|seg| seg == "..") {
        return bad("no .. in the path");
    }
    let mut path = path.to_owned();
    if !path.ends_with('/') {
        path.push('/');
    }
    Ok(Endpoint {
        tls,
        host,
        port,
        path,
    })
}

/// A request path segment the caller appends: plain characters only.
fn plain(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Why a request failed: a status other than 200 (callers may treat 404
/// differently), or anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GetError {
    Status(u16, String),
    Other(String),
}

impl std::fmt::Display for GetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(_, m) | Self::Other(m) => f.write_str(m),
        }
    }
}

impl From<String> for GetError {
    fn from(m: String) -> Self {
        Self::Other(m)
    }
}

/// `GET <base path><name>`: the body of a 200 answer of at most `max`
/// bytes, within `deadline`. Anything else is an error saying why.
pub async fn get(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
    deadline: Duration,
) -> Result<Bytes, String> {
    get_typed(e, tls, name, headers, max, deadline)
        .await
        .map_err(|e| e.to_string())
}

/// As [`get`], keeping the status of a refusal.
pub async fn get_typed(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
    deadline: Duration,
) -> Result<Bytes, GetError> {
    if !plain(name) {
        return Err(GetError::Other(format!(
            "internal: {name:?} is not a plain path segment"
        )));
    }
    match tokio::time::timeout(deadline, fetch(e, tls, name, headers, max)).await {
        Ok(r) => r,
        Err(_) => Err(GetError::Other(format!(
            "{} gave no answer in time",
            e.host
        ))),
    }
}

async fn fetch(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
) -> Result<Bytes, GetError> {
    let tcp = tokio::net::TcpStream::connect((e.host.as_str(), e.port))
        .await
        .map_err(|err| format!("cannot connect to {}: {}", e.host, err.kind()))?;
    let _ = tcp.set_nodelay(true);
    if e.tls {
        let host = ServerName::try_from(e.host.clone())
            .map_err(|_| GetError::Other("invalid host name".into()))?;
        let stream = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(host, tcp)
            .await
            .map_err(|err| format!("TLS with {}: {err}", e.host))?;
        request(stream, e, name, headers, max).await
    } else {
        request(tcp, e, name, headers, max).await
    }
}

async fn request<S>(
    io: S,
    e: &Endpoint,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
) -> Result<Bytes, GetError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = format!("{}{name}", e.path);
    let host = host_header(&e.host, e.port, e.tls);
    match exchange(io, &host, &target, headers, max, name).await? {
        Answer::Body(b) => Ok(b),
        // A redirect is an answer like any other refusal here: this
        // request is not sent anywhere else ([`get_following`] does that).
        Answer::Redirect(status, _) | Answer::Status(status) => Err(GetError::Status(
            status,
            format!("{} answered {status} for {name}", e.host),
        )),
    }
}

/// What one request was answered with.
enum Answer {
    /// 200: the body, at most the limit.
    Body(Bytes),
    /// 301, 302, 303, 307 or 308, with its `Location` if it has one that
    /// is text. The body is not read.
    Redirect(u16, Option<String>),
    /// Any other status.
    Status(u16),
}

/// The `Host` header for a server: an IPv6 literal in brackets, and the
/// port unless it is the scheme's own (a server on another port tells its
/// sites apart by it, and signs or redirects for the origin it was asked
/// as).
fn host_header(host: &str, port: u16, tls: bool) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == if tls { 443 } else { 80 } {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// One `GET <target>` on a fresh connection, with `host` as its `Host`
/// header ([`host_header`]); `name` is what the request is called in
/// errors (a target may carry a signed query, which belongs in no
/// message).
async fn exchange<S>(
    io: S,
    host: &str,
    target: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
    name: &str,
) -> Result<Answer, GetError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| format!("HTTP: {err}"))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut req = http::Request::get(target)
        .header(http::header::HOST, host)
        .header(http::header::USER_AGENT, "ployrix-gateway-admin");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req
        .body(Empty::<Bytes>::new())
        .map_err(|err| format!("HTTP: {err}"))?;
    let res = send
        .send_request(req)
        .await
        .map_err(|err| format!("HTTP: {err}"));
    let out = match res {
        Ok(res) if res.status() == http::StatusCode::OK => Limited::new(res.into_body(), max)
            .collect()
            .await
            .map(|c| Answer::Body(c.to_bytes()))
            .map_err(|_| GetError::Other(format!("the answer for {name} is too large or broken"))),
        Ok(res) if matches!(res.status().as_u16(), 301 | 302 | 303 | 307 | 308) => {
            Ok(Answer::Redirect(
                res.status().as_u16(),
                res.headers()
                    .get(http::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .map(str::to_owned),
            ))
        }
        Ok(res) => Ok(Answer::Status(res.status().as_u16())),
        Err(err) => Err(GetError::Other(err)),
    };
    driver.abort();
    out
}

/// The most redirects one download follows.
pub const MAX_REDIRECTS: usize = 5;
/// A `Location` longer than this is refused (a signed download URL is a
/// few hundred bytes).
const MAX_LOCATION: usize = 4096;

/// How [`get_following`] looks up the hosts it connects to.
#[derive(Debug, Clone, Default)]
pub struct Redirects {
    resolver: Resolver,
    /// Tests only: names whose servers listen on this machine, so a chain
    /// of redirects can be served from loopback. Not compiled into the
    /// panel: there, no redirect leads to this machine.
    #[cfg(test)]
    on_this_machine: Vec<String>,
}

/// One request of a chain: where it goes and what it asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hop {
    tls: bool,
    /// Lower case, an IPv6 literal without its brackets.
    host: String,
    port: u16,
    /// Path and query, as sent on the request line.
    target: String,
}

impl Hop {
    fn origin(&self) -> (bool, &str, u16) {
        (self.tls, &self.host, self.port)
    }

    /// Where a redirect answered by this hop leads: an `https://` URL, or
    /// a path on this same host when this hop is HTTPS itself. Nothing
    /// else is followed: no other scheme (plain HTTP among them), no
    /// credentials in the URL, no scheme-relative or relative reference.
    fn next(&self, location: Option<&str>) -> Result<Hop, String> {
        let location = location
            .ok_or_else(|| format!("{} answered with a redirect that names no place", self.host))?;
        if location.len() > MAX_LOCATION {
            return Err(format!("{} redirects to an overlong URL", self.host));
        }
        if location.starts_with('/') && !location.starts_with("//") {
            if !self.tls {
                return Err(format!(
                    "{} redirects without HTTPS: only https:// redirects are followed",
                    self.host
                ));
            }
            let uri: http::Uri = location
                .parse()
                .map_err(|_| format!("{} redirects to an invalid path", self.host))?;
            return Ok(Hop {
                target: uri
                    .path_and_query()
                    .map_or("/", http::uri::PathAndQuery::as_str)
                    .to_owned(),
                ..self.clone()
            });
        }
        // The scheme is told by the text before any parsing: a URL of
        // another scheme is refused whatever else it holds.
        if !location
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        {
            return Err(format!(
                "{} redirects to something other than an https:// URL: only https:// redirects are followed",
                self.host
            ));
        }
        let bad = || format!("{} redirects to an invalid URL", self.host);
        let uri: http::Uri = location.parse().map_err(|_| bad())?;
        let authority = uri.authority().ok_or_else(bad)?;
        if authority.as_str().contains('@') {
            return Err(format!(
                "{} redirects to a URL with credentials in it",
                self.host
            ));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = match authority.port() {
            None => 443,
            Some(p) => match p.as_u16() {
                0 => return Err(bad()),
                n => n,
            },
        };
        if host.is_empty() || ServerName::try_from(host.clone()).is_err() {
            return Err(bad());
        }
        Ok(Hop {
            tls: true,
            host,
            port,
            target: match uri.path_and_query().map(http::uri::PathAndQuery::as_str) {
                None | Some("") => "/".to_owned(),
                Some(t) => t.to_owned(),
            },
        })
    }
}

/// As [`get`], following redirects: up to [`MAX_REDIRECTS`], each one
/// decided here (the HTTP client follows nothing by itself).
///
/// - A redirect leads to an `https://` URL only ([`Hop::next`]).
/// - The host of every redirect is looked up once and judged by the rule
///   for upstream targets ([`Resolver::remote_addresses`]): this machine,
///   link-local and cloud metadata addresses are refused, and private
///   networks with them (a public release host never sends a download
///   there), as a literal and as what a name resolves to. The connection then goes to the very
///   addresses that were judged, never to the name again; the name is
///   used for the certificate check only.
/// - `headers` go to the configured host (scheme, host and port of `e`)
///   and to no other; nothing an answer sets (cookies) is ever sent on.
/// - A place visited twice ends the chain (a loop).
/// - `max` bounds the one body that is read (the final answer; the body
///   of a redirect is not read at all) and `deadline` the whole chain,
///   look-ups included.
///
/// The configured origin itself (scheme, host and port of `e`) is the
/// operator's choice: a mirror on this machine or on a private network is
/// allowed there ([`parse`]), and a redirect that stays on that origin
/// (another path of the mirror) is followed like the first request. Its
/// host is looked up once per request too. That holds only while every
/// earlier hop stayed on that origin: once a redirect has led elsewhere,
/// a redirect back to the configured origin is judged like any other
/// place and gets none of `headers`.
pub async fn get_following(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
    deadline: Duration,
    redirects: &Redirects,
) -> Result<Bytes, String> {
    if !plain(name) {
        return Err(format!("internal: {name:?} is not a plain path segment"));
    }
    let chain = follow(e, tls, name, headers, max, redirects);
    match tokio::time::timeout(deadline, chain).await {
        Ok(r) => r,
        Err(_) => Err(format!("{} gave no answer for {name} in time", e.host)),
    }
}

async fn follow(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    headers: &[(&'static str, &'static str)],
    max: usize,
    redirects: &Redirects,
) -> Result<Bytes, String> {
    let first = Hop {
        tls: e.tls,
        host: e.host.to_ascii_lowercase(),
        port: e.port,
        target: format!("{}{name}", e.path),
    };
    let mut visited = vec![first.clone()];
    let mut hop = first.clone();
    // Whether every hop so far, this one included, is on the configured
    // origin. Once a redirect has left it, another host decides where the
    // chain goes, so a later hop back to that origin is a place a
    // redirect names like any other.
    let mut at_home = true;
    loop {
        at_home = at_home && hop.origin() == first.origin();
        // The configured origin is the operator's choice wherever it is
        // (a mirror on this machine or a private network), and so is
        // another path of it while the chain has never left it; every
        // other place a redirect names is judged.
        let addresses = if at_home {
            redirects.resolver.addresses(&hop.host, hop.port).await
        } else {
            redirects.judged(&hop.host, hop.port).await
        }
        .map_err(|r| match visited.len() {
            1 => r.0,
            _ => format!("{name}: redirect refused: {}", r.0),
        })?;
        // Credentials and other headers of the caller stay with the host
        // they were meant for, and are not sent where another host
        // pointed (a path of its choosing on the configured origin).
        let headers = if at_home { headers } else { &[] };
        let answer = match send(&hop, &addresses, tls, headers, max, name).await {
            Ok(a) => a,
            Err(err) => return Err(err.to_string()),
        };
        let location = match answer {
            Answer::Body(b) => return Ok(b),
            Answer::Status(status) => {
                return Err(format!("{} answered {status} for {name}", hop.host));
            }
            Answer::Redirect(_, location) => location,
        };
        if visited.len() > MAX_REDIRECTS {
            return Err(format!(
                "{name}: more than {MAX_REDIRECTS} redirects, the last from {}",
                hop.host
            ));
        }
        let next = hop.next(location.as_deref())?;
        if visited.contains(&next) {
            return Err(format!(
                "{name}: the redirects from {} lead back to a place already visited (a loop)",
                hop.host
            ));
        }
        visited.push(next.clone());
        hop = next;
    }
}

impl Redirects {
    /// The addresses a redirect to `host` may be followed to.
    async fn judged(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, crate::guard::Refused> {
        #[cfg(test)]
        if self.on_this_machine.iter().any(|h| h == host) {
            return self.resolver.addresses(host, port).await;
        }
        self.resolver.remote_addresses(host, port).await
    }
}

/// One request of a chain, on a connection to one of `addresses` (already
/// looked up and, for a redirect, judged): the name is not looked up here.
async fn send(
    hop: &Hop,
    addresses: &[std::net::SocketAddr],
    tls: &Arc<ClientConfig>,
    headers: &[(&'static str, &'static str)],
    max: usize,
    name: &str,
) -> Result<Answer, GetError> {
    let mut tcp = Err(std::io::ErrorKind::AddrNotAvailable);
    for a in addresses {
        match tokio::net::TcpStream::connect(a).await {
            Ok(s) => {
                tcp = Ok(s);
                break;
            }
            Err(err) => tcp = Err(err.kind()),
        }
    }
    let tcp = tcp.map_err(|kind| format!("cannot connect to {}: {kind}", hop.host))?;
    let _ = tcp.set_nodelay(true);
    let host_header = host_header(&hop.host, hop.port, hop.tls);
    if hop.tls {
        let host = ServerName::try_from(hop.host.clone())
            .map_err(|_| GetError::Other("invalid host name".into()))?;
        let stream = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(host, tcp)
            .await
            .map_err(|err| format!("TLS with {}: {err}", hop.host))?;
        exchange(stream, &host_header, &hop.target, headers, max, name).await
    } else {
        exchange(tcp, &host_header, &hop.target, headers, max, name).await
    }
}

/// `POST <base path><name>` with a JSON body: the status and the body (at
/// most `max` bytes) of any answer, within `deadline`.
pub async fn post_json(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    name: &str,
    body: Vec<u8>,
    max: usize,
    deadline: Duration,
) -> Result<(u16, Bytes), String> {
    if !name.split('/').all(plain) {
        return Err(format!("internal: {name:?} is not a plain path"));
    }
    post_to(e, tls, &format!("{}{name}", e.path), body, max, deadline).await
}

/// [`post_json`] to a whole request target (path and query) that is not
/// one of the panel's own; errors never show it.
pub async fn post_to(
    e: &Endpoint,
    tls: &Arc<ClientConfig>,
    target: &str,
    body: Vec<u8>,
    max: usize,
    deadline: Duration,
) -> Result<(u16, Bytes), String> {
    let fut = async {
        let tcp = tokio::net::TcpStream::connect((e.host.as_str(), e.port))
            .await
            .map_err(|err| format!("cannot connect to {}: {}", e.host, err.kind()))?;
        let _ = tcp.set_nodelay(true);
        if e.tls {
            let host = ServerName::try_from(e.host.clone()).map_err(|_| "invalid host name")?;
            let stream = tokio_rustls::TlsConnector::from(tls.clone())
                .connect(host, tcp)
                .await
                .map_err(|err| format!("TLS with {}: {err}", e.host))?;
            post_on(stream, e, target, body, max).await
        } else {
            post_on(tcp, e, target, body, max).await
        }
    };
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| format!("{} gave no answer in time", e.host))?
}

async fn post_on<S>(
    io: S,
    e: &Endpoint,
    target: &str,
    body: Vec<u8>,
    max: usize,
) -> Result<(u16, Bytes), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| format!("HTTP: {err}"))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::post(target)
        .header(http::header::HOST, host_header(&e.host, e.port, e.tls))
        .header(http::header::USER_AGENT, "ployrix-gateway-admin")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(Bytes::from(body)))
        .map_err(|err| format!("HTTP: {err}"))?;
    let out = match send.send_request(req).await {
        Ok(res) => {
            let status = res.status().as_u16();
            Limited::new(res.into_body(), max)
                .collect()
                .await
                .map(|c| (status, c.to_bytes()))
                .map_err(|_| format!("the answer from {} is too large or broken", e.host))
        }
        Err(err) => Err(format!("HTTP: {err}")),
    };
    driver.abort();
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// What a test server answers for a path.
    #[derive(Clone)]
    pub(crate) enum Reply {
        File(Vec<u8>),
        /// 302 with this `Location`.
        To(String),
        /// Accepts the request and never answers.
        Silent,
    }

    /// The names the test servers answer for, their certificate, and a
    /// client that trusts it and resolves those names to loopback.
    pub(crate) struct Net {
        server: Arc<rustls::ServerConfig>,
        pub(crate) client: Arc<ClientConfig>,
        /// Lookups made, by name.
        pub(crate) lookups: Arc<Mutex<Vec<String>>>,
    }

    /// One HTTPS server on loopback.
    pub(crate) struct Site {
        pub(crate) port: u16,
        /// The head of every request it got, lower case.
        pub(crate) heads: Arc<Mutex<Vec<String>>>,
    }

    impl Site {
        pub(crate) fn requests(&self) -> usize {
            self.heads.lock().unwrap().len()
        }
    }

    /// Names that stand for remote hosts in these tests (their servers
    /// listen on loopback, which is allowed for them and only here), and
    /// names that lead where no redirect may go.
    const REMOTE: [&str; 3] = ["a.test", "b.test", "c.test"];

    fn lookup(name: &str) -> Vec<std::net::IpAddr> {
        let ip = match name {
            "metadata.test" => "169.254.169.254",
            "private.test" => "10.0.0.9",
            "carrier.test" => "100.64.0.9",
            "local6.test" => "fd12:3456::9",
            "bench.test" => "198.18.0.9",
            "teredo.test" => "2001::9",
            "mapped.test" => "::ffff:127.0.0.1",
            "nowhere.test" => return Vec::new(),
            _ => "127.0.0.1",
        };
        vec![ip.parse().unwrap()]
    }

    impl Net {
        pub(crate) fn new() -> Self {
            let names = [&REMOTE[..], &["inner.test", "127.0.0.1"]].concat();
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert = rcgen::CertificateParams::new(
                names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
            )
            .unwrap()
            .self_signed(&key)
            .unwrap();
            let der = cert.der().clone();
            #[allow(deprecated)] // ring: the provider the panel uses
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(der).unwrap();
            let client = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            Self {
                server: Arc::new(server),
                client: Arc::new(client),
                lookups: Arc::default(),
            }
        }

        /// The redirect rules as the panel has them, but for the names of
        /// [`REMOTE`], which may be served from this machine.
        pub(crate) fn redirects(&self) -> Redirects {
            let lookups = self.lookups.clone();
            Redirects {
                resolver: Resolver::custom(move |host, _| {
                    lookups.lock().unwrap().push(host.clone());
                    async move { Ok(lookup(&host)) }
                }),
                on_this_machine: REMOTE.iter().map(|n| (*n).to_owned()).collect(),
            }
        }

        /// A server answering `routes` (by path and query); anything else
        /// is a 404.
        pub(crate) async fn site(&self, routes: BTreeMap<String, Reply>) -> Site {
            let (site, routes_of) = self.open().await;
            *routes_of.lock().unwrap() = routes;
            site
        }

        /// A server whose routes are set once its port is known.
        pub(crate) async fn open(&self) -> (Site, Arc<Mutex<BTreeMap<String, Reply>>>) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let heads: Arc<Mutex<Vec<String>>> = Arc::default();
            let routes: Arc<Mutex<BTreeMap<String, Reply>>> = Arc::default();
            let acceptor = tokio_rustls::TlsAcceptor::from(self.server.clone());
            let (seen, served) = (heads.clone(), routes.clone());
            tokio::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let (acceptor, seen, served) = (acceptor.clone(), seen.clone(), served.clone());
                    tokio::spawn(async move {
                        let Ok(mut c) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match c.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).to_string();
                        let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                        seen.lock().unwrap().push(head.to_ascii_lowercase());
                        let reply = served.lock().unwrap().get(&path).cloned();
                        let (status, extra, body) = match reply {
                            Some(Reply::File(b)) => ("200 OK", String::new(), b),
                            Some(Reply::To(to)) => (
                                "302 Found",
                                format!("location: {to}\r\nset-cookie: visit=1\r\n"),
                                b"moved".to_vec(),
                            ),
                            Some(Reply::Silent) => {
                                tokio::time::sleep(Duration::from_secs(60)).await;
                                return;
                            }
                            None => ("404 Not Found", String::new(), Vec::new()),
                        };
                        let _ = c
                            .write_all(
                                format!(
                                    "HTTP/1.1 {status}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = c.write_all(&body).await;
                        let _ = c.shutdown().await;
                    });
                }
            });
            (Site { port, heads }, routes)
        }
    }

    fn routes<const N: usize>(r: [(&str, Reply); N]) -> BTreeMap<String, Reply> {
        r.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    const SECRETS: [(&str, &str); 2] = [
        ("authorization", "Bearer for-the-first-host-only"),
        ("cookie", "session=for-the-first-host-only"),
    ];

    /// `GET https://a.test:<port>/gateway/<name>` under the redirect rules.
    async fn fetch(net: &Net, first: &Site, name: &str, max: usize) -> Result<Bytes, String> {
        let e = parse(&format!("https://a.test:{}/gateway/", first.port), "x").unwrap();
        get_following(
            &e,
            &net.client,
            name,
            &SECRETS,
            max,
            Duration::from_secs(10),
            &net.redirects(),
        )
        .await
    }

    #[tokio::test]
    async fn a_download_follows_redirects_across_hosts_to_the_file() {
        let net = Net::new();
        let c = net
            .site(routes([(
                "/store/f?sig=a%2Fb&x=1",
                Reply::File(b"the file".to_vec()),
            )]))
            .await;
        let b = net
            .site(routes([(
                "/v1/f",
                Reply::To(format!("https://c.test:{}/store/f?sig=a%2Fb&x=1", c.port)),
            )]))
            .await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/v1/f", b.port)),
            )]))
            .await;
        assert_eq!(&fetch(&net, &a, "f", 64).await.unwrap()[..], b"the file");
        assert_eq!((a.requests(), b.requests(), c.requests()), (1, 1, 1));
        // Each host was looked up once: the connection went to the address
        // that lookup gave, not to the name again.
        let mut looked_up = net.lookups.lock().unwrap().clone();
        looked_up.sort();
        assert_eq!(looked_up, ["a.test", "b.test", "c.test"]);
    }

    #[tokio::test]
    async fn credentials_stay_with_the_host_they_were_sent_to() {
        let net = Net::new();
        let b = net
            .site(routes([("/f", Reply::File(b"ok".to_vec()))]))
            .await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/f", b.port)),
            )]))
            .await;
        fetch(&net, &a, "f", 64).await.unwrap();
        let first = a.heads.lock().unwrap()[0].clone();
        assert!(
            first.contains("authorization: bearer for-the-first-host-only"),
            "{first}"
        );
        assert!(
            first.contains("cookie: session=for-the-first-host-only"),
            "{first}"
        );
        let second = b.heads.lock().unwrap()[0].clone();
        assert!(!second.contains("authorization"), "{second}");
        // Neither the caller's cookie nor the one the first host set.
        assert!(!second.contains("cookie"), "{second}");
        assert!(!second.contains("for-the-first-host-only"), "{second}");

        // The same name on another port is another host.
        let (a2, a2_routes) = net.open().await;
        *a2_routes.lock().unwrap() = routes([(
            "/gateway/f",
            Reply::To(format!("https://a.test:{}/f", b.port)),
        )]);
        fetch(&net, &a2, "f", 64).await.unwrap();
        let other_port = b.heads.lock().unwrap()[1].clone();
        assert!(!other_port.contains("authorization"), "{other_port}");
        assert!(!other_port.contains("cookie"), "{other_port}");

        // A redirect to a path of the first host keeps them.
        let (a3, a3_routes) = net.open().await;
        *a3_routes.lock().unwrap() = routes([
            ("/gateway/f", Reply::To("/moved/f".into())),
            ("/moved/f", Reply::File(b"ok".to_vec())),
        ]);
        fetch(&net, &a3, "f", 64).await.unwrap();
        let same = a3.heads.lock().unwrap()[1].clone();
        assert!(same.contains("authorization: bearer"), "{same}");
    }

    #[tokio::test]
    async fn a_redirect_away_from_https_is_refused() {
        let net = Net::new();
        let b = net
            .site(routes([("/f", Reply::File(b"ok".to_vec()))]))
            .await;
        for to in [
            format!("http://b.test:{}/f", b.port),
            format!("HTTP://b.test:{}/f", b.port),
            format!("//b.test:{}/f", b.port),
            "ftp://b.test/f".to_owned(),
            "file:///etc/passwd".to_owned(),
            "f2".to_owned(),
            format!("https://user:pw@b.test:{}/f", b.port),
        ] {
            let a = net
                .site(routes([("/gateway/f", Reply::To(to.clone()))]))
                .await;
            let err = fetch(&net, &a, "f", 64).await.expect_err(&to);
            assert!(
                err.contains("only https:// redirects") || err.contains("credentials"),
                "{to}: {err}"
            );
        }
        assert_eq!(b.requests(), 0, "nothing was asked of the target");
    }

    #[tokio::test]
    async fn a_redirect_to_this_machine_or_a_metadata_address_is_refused() {
        let net = Net::new();
        // A server on loopback that would answer, with a certificate for
        // every name and literal below: only the address rule stops these.
        let inner = net
            .site(routes([("/f", Reply::File(b"local".to_vec()))]))
            .await;
        for to in [
            format!("https://127.0.0.1:{}/f", inner.port),
            format!("https://[::1]:{}/f", inner.port),
            format!("https://[::ffff:127.0.0.1]:{}/f", inner.port),
            format!("https://localhost:{}/f", inner.port),
            format!("https://127.1:{}/f", inner.port),
            "https://169.254.169.254/latest/meta-data/".to_owned(),
            "https://100.100.100.200/f".to_owned(),
            "https://[fd00:ec2::254]/f".to_owned(),
            "https://0.0.0.0/f".to_owned(),
            // Names that resolve there.
            format!("https://inner.test:{}/f", inner.port),
            format!("https://mapped.test:{}/f", inner.port),
            "https://metadata.test/f".to_owned(),
            // Private networks, as literals, inside IPv6 and behind names.
            "https://10.0.0.5/f".to_owned(),
            "https://172.16.0.1/f".to_owned(),
            "https://172.31.255.254/f".to_owned(),
            "https://192.168.1.1/f".to_owned(),
            "https://100.64.0.1/f".to_owned(),
            "https://100.127.255.254/f".to_owned(),
            "https://[fd12:3456::1]/f".to_owned(),
            "https://[fc00::1]/f".to_owned(),
            "https://[::ffff:10.0.0.5]/f".to_owned(),
            "https://[64:ff9b::a00:5]/f".to_owned(),
            "https://[64:ff9b::c0a8:101]/f".to_owned(),
            "https://private.test/f".to_owned(),
            "https://carrier.test/f".to_owned(),
            "https://local6.test/f".to_owned(),
            // A name without an address is not connected to by name either.
            "https://nowhere.test/f".to_owned(),
        ] {
            let a = net
                .site(routes([("/gateway/f", Reply::To(to.clone()))]))
                .await;
            let err = fetch(&net, &a, "f", 64).await.expect_err(&to);
            assert!(
                err.contains("are not fetched from")
                    || err.contains("has no address")
                    || err.contains("invalid URL"),
                "{to}: {err}"
            );
        }
        assert_eq!(inner.requests(), 0, "nothing on this machine was asked");
    }

    #[tokio::test]
    async fn a_mirror_on_this_machine_may_redirect_within_itself_and_nowhere_private() {
        let net = Net::new();
        // The operator's mirror: a literal loopback address, which no
        // redirect from elsewhere may lead to.
        let get = async |mirror: &Site| {
            let e = parse(&format!("https://127.0.0.1:{}/gateway/", mirror.port), "x").unwrap();
            get_following(
                &e,
                &net.client,
                "f",
                &SECRETS,
                64,
                Duration::from_secs(10),
                &net.redirects(),
            )
            .await
        };
        let mirror = net
            .site(routes([
                ("/gateway/f", Reply::To("/files/f".into())),
                ("/files/f", Reply::File(b"mirrored".to_vec())),
            ]))
            .await;
        assert_eq!(&get(&mirror).await.unwrap()[..], b"mirrored");
        assert_eq!(mirror.requests(), 2);
        // The same origin written out in full is the same place.
        let (full, full_routes) = net.open().await;
        *full_routes.lock().unwrap() = routes([
            (
                "/gateway/f",
                Reply::To(format!("https://127.0.0.1:{}/files/f", full.port)),
            ),
            ("/files/f", Reply::File(b"mirrored".to_vec())),
        ]);
        assert_eq!(&get(&full).await.unwrap()[..], b"mirrored");

        // Another server of this machine, or a private address, is not
        // the mirror: a redirect there is refused as from any host.
        let inner = net
            .site(routes([("/f", Reply::File(b"local".to_vec()))]))
            .await;
        for to in [
            format!("https://127.0.0.1:{}/f", inner.port),
            format!("https://localhost:{}/f", inner.port),
            format!("https://inner.test:{}/f", inner.port),
            "https://10.0.0.5/f".to_owned(),
            "https://private.test/f".to_owned(),
        ] {
            let other = net
                .site(routes([("/gateway/f", Reply::To(to.clone()))]))
                .await;
            let err = get(&other).await.expect_err(&to);
            assert!(err.contains("are not fetched from"), "{to}: {err}");
        }
        assert_eq!(
            inner.requests(),
            0,
            "nothing else on this machine was asked"
        );
    }

    /// The mirror's own redirects are followed only while the chain has
    /// never left it. Mirror (on this machine) to a public host and back
    /// to the mirror: the last step is a redirect from that host to this
    /// machine, refused like any other, and the mirror is not asked again
    /// with the caller's headers.
    #[tokio::test]
    async fn a_redirect_back_to_the_mirror_from_another_host_is_refused() {
        let net = Net::new();
        let (mirror, mirror_routes) = net.open().await;
        let away = net
            .site(routes([(
                "/hop",
                Reply::To(format!("https://127.0.0.1:{}/internal/secret", mirror.port)),
            )]))
            .await;
        *mirror_routes.lock().unwrap() = routes([
            (
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/hop", away.port)),
            ),
            ("/internal/secret", Reply::File(b"inner".to_vec())),
        ]);
        let e = parse(&format!("https://127.0.0.1:{}/gateway/", mirror.port), "x").unwrap();
        let err = get_following(
            &e,
            &net.client,
            "f",
            &SECRETS,
            64,
            Duration::from_secs(10),
            &net.redirects(),
        )
        .await
        .expect_err("refused");
        assert!(err.contains("redirect refused"), "{err}");
        assert!(err.contains("are not fetched from"), "{err}");
        assert_eq!(mirror.requests(), 1, "the mirror was asked once, at first");
        assert_eq!(away.requests(), 1);
        let head = away.heads.lock().unwrap()[0].clone();
        assert!(!head.contains("for-the-first-host-only"), "{head}");
    }

    /// A public first host that is left and returned to is reached again
    /// (it is a public place like any other), without the caller's
    /// headers: the path was chosen by the other host.
    #[tokio::test]
    async fn a_return_to_the_first_host_carries_no_caller_headers() {
        let net = Net::new();
        let (first, first_routes) = net.open().await;
        let away = net
            .site(routes([(
                "/hop",
                Reply::To(format!("https://a.test:{}/back", first.port)),
            )]))
            .await;
        *first_routes.lock().unwrap() = routes([
            (
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/hop", away.port)),
            ),
            ("/back", Reply::File(b"file".to_vec())),
        ]);
        assert_eq!(&fetch(&net, &first, "f", 64).await.unwrap()[..], b"file");
        let heads = first.heads.lock().unwrap().clone();
        assert_eq!(heads.len(), 2);
        assert!(heads[0].contains("for-the-first-host-only"), "{}", heads[0]);
        assert!(
            !heads[1].contains("for-the-first-host-only"),
            "{}",
            heads[1]
        );
    }

    #[tokio::test]
    async fn a_redirect_to_a_range_that_is_no_public_destination_is_refused() {
        let net = Net::new();
        for to in [
            "https://0.1.2.3/f",
            "https://192.0.0.8/f",
            "https://198.18.0.1/f",
            "https://198.19.255.254/f",
            "https://240.0.0.1/f",
            "https://255.255.255.255/f",
            "https://[64:ff9b:1::a00:5]/f",
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/f",
            "https://[::ffff:198.18.0.1]/f",
            "https://bench.test/f",
            "https://teredo.test/f",
        ] {
            let a = net
                .site(routes([("/gateway/f", Reply::To(to.to_owned()))]))
                .await;
            let err = fetch(&net, &a, "f", 64).await.expect_err(to);
            assert!(err.contains("are not fetched from"), "{to}: {err}");
        }
    }

    #[tokio::test]
    async fn the_host_header_names_a_port_that_is_not_the_schemes_own() {
        let net = Net::new();
        let b = net
            .site(routes([("/f", Reply::File(b"ok".to_vec()))]))
            .await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/f", b.port)),
            )]))
            .await;
        fetch(&net, &a, "f", 64).await.unwrap();
        for (site, name) in [(&a, "a.test"), (&b, "b.test")] {
            let head = site.heads.lock().unwrap()[0].clone();
            assert!(
                head.contains(&format!("\r\nhost: {name}:{}\r\n", site.port)),
                "{head}"
            );
        }
        // Requests that follow nothing say the same.
        let e = parse(&format!("https://127.0.0.1:{}/", b.port), "x").unwrap();
        get(&e, &net.client, "f", &[], 64, Duration::from_secs(10))
            .await
            .unwrap();
        let head = b.heads.lock().unwrap()[1].clone();
        assert!(
            head.contains(&format!("\r\nhost: 127.0.0.1:{}\r\n", b.port)),
            "{head}"
        );
        // The scheme's own port is left out; an IPv6 literal is bracketed.
        assert_eq!(host_header("a.test", 443, true), "a.test");
        assert_eq!(host_header("localhost", 80, false), "localhost");
        assert_eq!(host_header("a.test", 80, true), "a.test:80");
        assert_eq!(host_header("localhost", 443, false), "localhost:443");
        assert_eq!(host_header("::1", 443, true), "[::1]");
        assert_eq!(host_header("::1", 8443, true), "[::1]:8443");
    }

    #[tokio::test]
    async fn five_redirects_are_followed_and_a_sixth_is_refused() {
        let net = Net::new();
        let chain = |hops: usize| {
            let mut r = BTreeMap::new();
            r.insert("/gateway/f".to_owned(), Reply::To("/hop/1".into()));
            for i in 1..hops {
                r.insert(format!("/hop/{i}"), Reply::To(format!("/hop/{}", i + 1)));
            }
            r.insert(format!("/hop/{hops}"), Reply::File(b"end".to_vec()));
            r
        };
        let a = net.site(chain(5)).await;
        assert_eq!(&fetch(&net, &a, "f", 64).await.unwrap()[..], b"end");
        assert_eq!(a.requests(), 6);

        let a = net.site(chain(6)).await;
        let err = fetch(&net, &a, "f", 64).await.expect_err("six redirects");
        assert!(err.contains("more than 5 redirects"), "{err}");
        assert_eq!(a.requests(), 6, "the sixth redirect is not followed");
    }

    #[tokio::test]
    async fn a_redirect_loop_ends_at_once() {
        let net = Net::new();
        let (b, b_routes) = net.open().await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/back", b.port)),
            )]))
            .await;
        *b_routes.lock().unwrap() = routes([(
            "/back",
            Reply::To(format!("https://a.test:{}/gateway/f", a.port)),
        )]);
        let err = fetch(&net, &a, "f", 64).await.expect_err("a loop");
        assert!(err.contains("a loop"), "{err}");
        assert_eq!((a.requests(), b.requests()), (1, 1));

        // A place that redirects to itself.
        let a = net
            .site(routes([("/gateway/f", Reply::To("/gateway/f".into()))]))
            .await;
        let err = fetch(&net, &a, "f", 64).await.expect_err("a loop");
        assert!(err.contains("a loop"), "{err}");
        assert_eq!(a.requests(), 1);
    }

    #[tokio::test]
    async fn the_size_limit_holds_after_a_redirect() {
        let net = Net::new();
        let b = net
            .site(routes([
                ("/fits", Reply::File(vec![b'x'; 64])),
                ("/large", Reply::File(vec![b'x'; 65])),
            ]))
            .await;
        let a = net
            .site(routes([
                (
                    "/gateway/fits",
                    Reply::To(format!("https://b.test:{}/fits", b.port)),
                ),
                (
                    "/gateway/large",
                    Reply::To(format!("https://b.test:{}/large", b.port)),
                ),
            ]))
            .await;
        assert_eq!(fetch(&net, &a, "fits", 64).await.unwrap().len(), 64);
        let err = fetch(&net, &a, "large", 64).await.expect_err("too large");
        assert!(err.contains("too large"), "{err}");
    }

    #[tokio::test]
    async fn the_deadline_covers_the_whole_chain() {
        let net = Net::new();
        let b = net.site(routes([("/f", Reply::Silent)])).await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/f", b.port)),
            )]))
            .await;
        let e = parse(&format!("https://a.test:{}/gateway/", a.port), "x").unwrap();
        let started = std::time::Instant::now();
        let err = get_following(
            &e,
            &net.client,
            "f",
            &[],
            64,
            Duration::from_millis(400),
            &net.redirects(),
        )
        .await
        .expect_err("no answer");
        assert!(err.contains("in time"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(b.requests(), 1);
    }

    #[tokio::test]
    async fn requests_that_do_not_follow_report_a_redirect_as_a_refusal() {
        let net = Net::new();
        let b = net
            .site(routes([("/f", Reply::File(b"ok".to_vec()))]))
            .await;
        let a = net
            .site(routes([(
                "/gateway/f",
                Reply::To(format!("https://b.test:{}/f", b.port)),
            )]))
            .await;
        let e = parse(&format!("https://127.0.0.1:{}/gateway/", a.port), "x").unwrap();
        let err = get_typed(&e, &net.client, "f", &[], 64, Duration::from_secs(10))
            .await
            .expect_err("not followed");
        assert!(matches!(err, GetError::Status(302, _)), "{err:?}");
        assert_eq!(b.requests(), 0);
    }

    #[test]
    fn urls_are_strict() {
        let e = parse("https://releases.example.com/gateway", "x").unwrap();
        assert_eq!(e.path, "/gateway/");
        assert_eq!(e.port, 443);
        assert!(parse("http://127.0.0.1:8000/r/", "x").is_ok());
        for bad in [
            "ftp://a/",
            "http://example.com/",
            "https://u:p@example.com/",
            "https://example.com/?a=1",
            "https://example.com/#x",
            "https://example.com/a%2e/",
            "https://example.com/../x/",
            "https://example.com:0/",
            "https:///x",
            "https://exa mple.com/",
        ] {
            assert!(parse(bad, "x").is_err(), "{bad}");
        }
    }

    #[test]
    fn names_are_plain_segments() {
        assert!(plain("manifest.json.sig"));
        assert!(plain("ployrix-gateway-linux-x86_64"));
        for bad in ["", ".", "..", "a/b", "a?b", "a b", "a%2f"] {
            assert!(!plain(bad), "{bad}");
        }
    }
}
