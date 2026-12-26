//! The gateway's own admin API, the only way this process changes traffic
//! (ADR G0008): `GET /status`, `GET /metrics`, `GET/PUT /config`,
//! `GET /providers`. Plain HTTP to loopback or, preferably, a Unix socket
//! (the installer's default); the bearer token is read from a file and
//! never logged.

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use ployrix_gateway_config::without_credentials;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
/// Most bytes of an answer; [`GatewayApi::at_most`] sets another limit.
const MAX_BODY: usize = 64 * 1024 * 1024;

/// Where the gateway's admin API listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    /// A remote node's admin API over mutual TLS (`host:port`); made only
    /// by [`GatewayApi::remote`].
    Remote(String, u16),
}

impl Endpoint {
    /// `addr:port` (loopback) or `unix:/absolute/path`.
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some(p) = s.strip_prefix("unix:") {
            let p = PathBuf::from(p);
            if !p.is_absolute() {
                return Err(format!("{s}: the socket path must be absolute"));
            }
            return Ok(Self::Unix(p));
        }
        s.parse()
            .map(Self::Tcp)
            .map_err(|_| format!("{}: use addr:port or unix:/path", without_credentials(s)))
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(a) => write!(f, "{a}"),
            Self::Unix(p) => write!(f, "unix:{}", p.display()),
            Self::Remote(h, p) if h.contains(':') => write!(f, "[{h}]:{p}"),
            Self::Remote(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

#[derive(Clone)]
pub struct GatewayApi {
    addr: Endpoint,
    token_file: PathBuf,
    /// A remote node's token, kept sealed in the database (no file).
    inline_token: Option<std::sync::Arc<str>>,
    /// A remote node: TLS settings and the name its certificate must carry.
    tls: Option<(
        std::sync::Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    /// The WAF this process manages, loaded around every apply.
    waf: Option<std::sync::Arc<crate::waf::WafControl>>,
    /// Most bytes of an answer that are read.
    max_answer: usize,
}

impl std::fmt::Debug for GatewayApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GatewayApi({})", self.addr)
    }
}

/// What the gateway answered.
#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub body: Bytes,
}

impl Answer {
    /// The whole answer as a tree, which can take ninety times the bytes it
    /// has: for this installation's own gateway. What another machine
    /// answers is read with [`Self::read`].
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
    /// The parts of the answer `T` has; the rest is skipped, not kept.
    pub fn read<'a, T: serde::Deserialize<'a>>(&'a self) -> Option<T> {
        serde_json::from_slice(&self.body).ok()
    }
    /// The answer's `error`, fit to be shown.
    pub fn error(&self) -> Option<String> {
        #[derive(serde::Deserialize)]
        struct Refused {
            error: String,
        }
        self.read::<Refused>().map(|r| line(&r.error))
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Text another machine sent, as a line to show: without control characters
/// and at most 300 long.
pub fn line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

/// `host:port` or `[v6]:port`; the host is a DNS name or an IP address.
pub fn split_host_port(s: &str) -> Result<(String, u16), String> {
    let bad = || format!("{}: use host:port", without_credentials(s));
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let (h, rest) = v6.split_once(']').ok_or_else(bad)?;
        (h, rest.strip_prefix(':').ok_or_else(bad)?)
    } else {
        s.rsplit_once(':').ok_or_else(bad)?
    };
    let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or_else(bad)?;
    let plain = host.parse::<std::net::IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
    if !plain {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

impl From<SocketAddr> for Endpoint {
    fn from(a: SocketAddr) -> Self {
        Self::Tcp(a)
    }
}

/// A request body: bytes in memory or a file streamed from disk.
type ReqBody = BoxBody<Bytes, std::io::Error>;

type Sender = hyper::client::conn::http1::SendRequest<ReqBody>;

/// An open connection to a gateway's admin API; of no use after an error.
pub struct Line {
    auth: http::HeaderValue,
    send: Sender,
    max_answer: usize,
}

impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Line").finish_non_exhaustive()
    }
}

impl Line {
    /// `POST`s a JSON document.
    pub async fn post(&mut self, path: &str, body: Vec<u8>) -> Result<Answer, String> {
        self.send
            .ready()
            .await
            .map_err(|e| format!("gateway admin API: {e}"))?;
        let body = Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed();
        request(
            &mut self.send,
            self.auth.clone(),
            Method::POST,
            path,
            body,
            true,
            &[],
            self.max_answer,
        )
        .await
    }
}

fn bearer(token: &str) -> Result<http::HeaderValue, String> {
    let mut auth = http::HeaderValue::try_from(format!("Bearer {token}"))
        .map_err(|_| "the gateway token is not a valid header".to_owned())?;
    auth.set_sensitive(true);
    Ok(auth)
}

#[allow(clippy::too_many_arguments)]
async fn request(
    send: &mut Sender,
    auth: http::HeaderValue,
    method: Method,
    path: &str,
    body: ReqBody,
    json: bool,
    headers: &[(&str, String)],
    max_answer: usize,
) -> Result<Answer, String> {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::AUTHORIZATION, auth);
    if json {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    let req = req.body(body).map_err(|e| e.to_string())?;
    let resp = send
        .send_request(req)
        .await
        .map_err(|e| format!("gateway admin API: {e}"))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), max_answer)
        .collect()
        .await
        .map_err(|e| format!("gateway admin API: {e}"))?
        .to_bytes();
    Ok(Answer { status, body })
}

async fn handshake<S>(stream: S) -> Result<Sender, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
        .await
        .map_err(|e| format!("gateway admin API: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(send)
}

impl GatewayApi {
    /// A TCP `addr` must be a loopback address: the token travels in clear.
    pub fn new(addr: impl Into<Endpoint>, token_file: PathBuf) -> Result<Self, String> {
        let addr = addr.into();
        if let Endpoint::Tcp(a) = &addr
            && !a.ip().is_loopback()
        {
            return Err(format!(
                "--gateway-admin {a}: the gateway's admin API is reached on loopback only"
            ));
        }
        if matches!(addr, Endpoint::Remote(..)) {
            return Err("a remote node needs mutual TLS (GatewayApi::remote)".into());
        }
        Ok(Self {
            addr,
            token_file,
            inline_token: None,
            tls: None,
            waf: None,
            max_answer: MAX_BODY,
        })
    }

    /// A remote node's admin API over mutual TLS: `address` is
    /// `host:port`, the node's certificate must name `server_name`.
    pub fn remote(
        address: &str,
        server_name: String,
        tls: std::sync::Arc<rustls::ClientConfig>,
        token: String,
    ) -> Result<Self, String> {
        let (host, port) = split_host_port(address)?;
        let name = rustls::pki_types::ServerName::try_from(server_name)
            .map_err(|_| "invalid node certificate name".to_owned())?;
        Ok(Self {
            addr: Endpoint::Remote(host, port),
            token_file: PathBuf::new(),
            inline_token: Some(token.into()),
            tls: Some((tls, name)),
            waf: None,
            max_answer: MAX_BODY,
        })
    }

    /// Loads `waf`'s configuration around every apply (ADR G0009).
    #[must_use]
    pub fn with_waf(mut self, waf: std::sync::Arc<crate::waf::WafControl>) -> Self {
        self.waf = Some(waf);
        self
    }

    /// Reads no more than `bytes` of an answer: a longer one is an error.
    #[must_use]
    pub fn at_most(mut self, bytes: usize) -> Self {
        self.max_answer = bytes;
        self
    }

    pub fn waf(&self) -> Option<&std::sync::Arc<crate::waf::WafControl>> {
        self.waf.as_ref()
    }

    pub fn token_file(&self) -> &std::path::Path {
        &self.token_file
    }

    pub fn addr(&self) -> &Endpoint {
        &self.addr
    }

    async fn token(&self) -> Result<String, String> {
        if let Some(t) = &self.inline_token {
            return Ok(t.to_string());
        }
        let name = || format!("gateway token file {}", self.token_file.display());
        let meta = tokio::fs::metadata(&self.token_file)
            .await
            .map_err(|e| format!("{}: {e}", name()))?;
        // A token is one short line: refuse anything else before reading it.
        if !meta.is_file() || meta.len() > 4096 {
            return Err(format!("{}: not a small regular file", name()));
        }
        let t = tokio::fs::read_to_string(&self.token_file)
            .await
            .map_err(|e| format!("{}: {e}", name()))?;
        let t = t.trim().to_owned();
        if t.len() < 32 || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(
                "the gateway token file must hold the gateway's admin token (32+ characters)"
                    .into(),
            );
        }
        Ok(t)
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Answer, String> {
        self.call_with(method, path, body, &[]).await
    }

    /// As [`Self::call`] with extra request headers (never credentials).
    pub async fn call_with(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        headers: &[(&str, String)],
    ) -> Result<Answer, String> {
        let json = body.is_some();
        let body = Full::new(Bytes::from(body.unwrap_or_default()))
            .map_err(|never| match never {})
            .boxed();
        self.send(method, path, body, json, headers, TIMEOUT).await
    }

    /// `PUT`s `len` bytes of `file` as the body, streamed from disk; the
    /// time allowed grows with the size (at least 512 KiB/s).
    pub async fn put_file(
        &self,
        path: &str,
        file: tokio::fs::File,
        len: u64,
        headers: &[(&str, String)],
    ) -> Result<Answer, String> {
        use tokio::io::AsyncReadExt as _;
        let stream = futures::stream::unfold(
            (file.take(len), vec![0u8; 64 * 1024]),
            |(mut f, mut buf)| async move {
                match f.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&buf[..n]);
                        Some((Ok(hyper::body::Frame::data(chunk)), (f, buf)))
                    }
                    Err(e) => Some((Err(e), (f, buf))),
                }
            },
        );
        let body = http_body_util::StreamBody::new(stream).boxed();
        let mut all: Vec<(&str, String)> = headers.to_vec();
        all.push(("content-length", len.to_string()));
        let timeout = TIMEOUT + Duration::from_secs(len / (512 * 1024));
        self.send(Method::PUT, path, body, false, &all, timeout)
            .await
    }

    /// A new connection to the admin API.
    async fn connect(&self) -> Result<Sender, String> {
        match &self.addr {
            Endpoint::Tcp(a) => {
                handshake(
                    tokio::net::TcpStream::connect(a)
                        .await
                        .map_err(|e| format!("gateway admin API {a}: {e}"))?,
                )
                .await
            }
            Endpoint::Remote(h, port) => {
                let Some((tls, name)) = &self.tls else {
                    return Err("internal: a remote node without TLS settings".into());
                };
                let tcp = tokio::net::TcpStream::connect((h.as_str(), *port))
                    .await
                    .map_err(|e| format!("node admin API {}: {e}", self.addr))?;
                let _ = tcp.set_nodelay(true);
                let tls = tokio_rustls::TlsConnector::from(tls.clone())
                    .connect(name.clone(), tcp)
                    .await
                    .map_err(|e| format!("node admin API {}: TLS: {e}", self.addr))?;
                handshake(tls).await
            }
            #[cfg(unix)]
            Endpoint::Unix(p) => {
                handshake(
                    tokio::net::UnixStream::connect(p)
                        .await
                        .map_err(|e| format!("gateway admin API {}: {e}", p.display()))?,
                )
                .await
            }
            #[cfg(not(unix))]
            Endpoint::Unix(p) => Err(format!("{}: Unix sockets need a Unix system", p.display())),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: ReqBody,
        json: bool,
        headers: &[(&str, String)],
        timeout: Duration,
    ) -> Result<Answer, String> {
        let auth = bearer(&self.token().await?)?;
        let fut = async {
            let mut send = self.connect().await?;
            let most = self.max_answer;
            request(&mut send, auth, method, path, body, json, headers, most).await
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            format!(
                "gateway admin API {}: no answer in {} s",
                self.addr,
                timeout.as_secs()
            )
        })?
    }

    /// A connection to keep, for calls that come one after another. The
    /// caller limits the time.
    pub async fn line(&self) -> Result<Line, String> {
        Ok(Line {
            auth: bearer(&self.token().await?)?,
            send: self.connect().await?,
            max_answer: self.max_answer,
        })
    }

    pub async fn get(&self, path: &str) -> Result<Answer, String> {
        self.call(Method::GET, path, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_loopback_or_absolute_sockets() {
        assert_eq!(
            Endpoint::parse("unix:/run/ployrix-gateway/admin.sock").unwrap(),
            Endpoint::Unix("/run/ployrix-gateway/admin.sock".into())
        );
        assert!(Endpoint::parse("unix:relative.sock").is_err());
        assert!(Endpoint::parse("nonsense").is_err());
        let tcp = Endpoint::parse("127.0.0.1:9901").unwrap();
        assert!(GatewayApi::new(tcp, "t".into()).is_ok());
        let public = Endpoint::parse("192.0.2.1:9901").unwrap();
        assert!(GatewayApi::new(public, "t".into()).is_err());
    }
}
