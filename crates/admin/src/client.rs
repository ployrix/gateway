//! Client of the admin process's management API (`/api/v1`), shared by the
//! command line and the terminal management center.
//!
//! It authenticates with a scoped API token (`Authorization: Bearer`), so
//! every request goes through the same authorization, validation, guards and
//! audit as the web panel. The token comes from the environment or a file,
//! never from a command-line argument, and is never printed. Plain HTTP is
//! refused unless the address is loopback.

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// The panel's default address (`ployrix-gateway-admin serve --listen`).
pub const DEFAULT_URL: &str = "http://127.0.0.1:9443";
/// Environment variable holding the management URL.
pub const URL_ENV: &str = "PLOYRIX_GATEWAY_URL";
/// Environment variable holding an API token.
pub const TOKEN_ENV: &str = "PLOYRIX_GATEWAY_TOKEN";
/// Environment variable naming a file that holds an API token.
pub const TOKEN_FILE_ENV: &str = "PLOYRIX_GATEWAY_TOKEN_FILE";

/// Root's socket of a terminal-mode installation
/// (`ployrix-gateway-admin serve --root-socket`): used when neither a URL
/// nor a token is given, so `sudo ployrix-gateway manage` needs no setup on
/// that server. No token goes over it: the server admits root because the
/// kernel says the peer is root.
pub const ROOT_SOCKET: &str = "/run/ployrix-gateway-admin/root.sock";

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_TOKEN_FILE: u64 = 4096;

/// A failed call, sorted so callers can map it to a stable exit status.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Bad local input: URL, token source, CA file.
    #[error("{0}")]
    Setup(String),
    /// The management API could not be reached or answered garbage.
    #[error("{0}")]
    Transport(String),
    /// The API answered with an error status. Its message says what is
    /// wrong; the number is for those whose cause is on the server.
    #[error("{message}{}", if *status < 500 { String::new() } else { format!(" (HTTP {status})") })]
    Api { status: u16, message: String },
}

impl ClientError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Where and how to connect. Built from options and the environment.
#[derive(Clone)]
pub struct Target {
    pub url: String,
    pub token: Zeroizing<String>,
    pub ca_file: Option<PathBuf>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("url", &self.url)
            .field("token", &"***")
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

impl Target {
    /// URL from `url` or the environment; token from `token_file`, then
    /// `PLOYRIX_GATEWAY_TOKEN_FILE`, then `PLOYRIX_GATEWAY_TOKEN`.
    ///
    /// With none of these given, root's socket on the gateway's own server
    /// ([`ROOT_SOCKET`]) is used when it exists, with no token; `unix:/path`
    /// names a socket explicitly.
    pub fn resolve(
        url: Option<&str>,
        token_file: Option<&Path>,
        ca_file: Option<PathBuf>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, ClientError> {
        Self::resolve_with(url, token_file, ca_file, env, Path::new(ROOT_SOCKET))
    }

    fn resolve_with(
        url: Option<&str>,
        token_file: Option<&Path>,
        ca_file: Option<PathBuf>,
        env: &dyn Fn(&str) -> Option<String>,
        local: &Path,
    ) -> Result<Self, ClientError> {
        // Only when nothing names another panel or token.
        let nothing_given = url.is_none()
            && token_file.is_none()
            && [URL_ENV, TOKEN_ENV, TOKEN_FILE_ENV]
                .iter()
                .all(|k| env(k).is_none());
        if nothing_given && is_socket(local) {
            return Ok(Self {
                url: format!("unix:{}", local.display()),
                token: Zeroizing::new(String::new()),
                ca_file,
            });
        }
        let url = url
            .map(str::to_owned)
            .or_else(|| env(URL_ENV))
            .unwrap_or_else(|| DEFAULT_URL.to_owned());
        // A socket named explicitly: root's needs no token.
        if url.starts_with("unix:")
            && token_file.is_none()
            && env(TOKEN_FILE_ENV).is_none()
            && env(TOKEN_ENV).is_none()
        {
            return Ok(Self {
                url,
                token: Zeroizing::new(String::new()),
                ca_file,
            });
        }
        let token = match token_file
            .map(Path::to_path_buf)
            .or_else(|| env(TOKEN_FILE_ENV).map(PathBuf::from))
        {
            Some(p) => read_token_file(&p)?,
            None => Zeroizing::new(env(TOKEN_ENV).ok_or_else(|| {
                #[cfg(unix)]
                let root = rustix::process::geteuid().is_root();
                #[cfg(not(unix))]
                let root = false;
                let here = nothing_given.then_some(local);
                ClientError::Setup(no_token(here, root))
            })?),
        };
        let token = Zeroizing::new(token.trim().to_owned());
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ClientError::Setup(
                "the API token is empty or holds invalid characters".into(),
            ));
        }
        Ok(Self {
            url,
            token,
            ca_file,
        })
    }
}

/// Whether `p` is a Unix socket (not following a link).
/// What to do about a missing token. `here`: where root's socket would be, of
/// a command that names no other server.
fn no_token(here: Option<&Path>, root: bool) -> String {
    let token = format!(
        "set {TOKEN_FILE_ENV} or pass --token-file (tokens are made in the panel, under Users and access → API tokens)"
    );
    match here {
        // (Its folder can be seen by all, the socket in it only by root.)
        Some(socket) if !root && socket.parent().is_some_and(Path::exists) => format!(
            "no API token. On this server root needs none: run the command with sudo. Or {token}"
        ),
        Some(_) if root => format!(
            "no API token, and no management service runs on this server that lets root in without one (systemctl status ployrix-gateway-admin; a headless installation has none and is managed by its gateway.json). For a gateway elsewhere give --url, and {token}"
        ),
        _ => format!("no API token: {token}"),
    }
}

fn is_socket(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        false
    }
}

/// Why a token file's metadata is refused, if it is: not a regular file,
/// larger than [`MAX_TOKEN_FILE`], owned by another user than the effective
/// user (root excepted), setuid/setgid/sticky bits, or a mode other than
/// 600 or 400.
fn token_file_problem(is_file: bool, len: u64, uid: u32, mode: u32, euid: u32) -> Option<String> {
    if !is_file {
        return Some("not a regular file".into());
    }
    if len > MAX_TOKEN_FILE {
        return Some(format!("larger than {MAX_TOKEN_FILE} bytes"));
    }
    // Root may read a file another user prepared (`sudo … --admin-password-file
    // pw`); that user supplied the secret anyway. Everyone else must own it.
    if uid != euid && euid != 0 {
        return Some(format!(
            "owned by uid {uid}, not by the user running this command (uid {euid})"
        ));
    }
    if mode & 0o7000 != 0 {
        return Some("has setuid, setgid or sticky bits".into());
    }
    if mode & 0o077 != 0 {
        return Some("readable or writable by other users; chmod 600 it".into());
    }
    // Exactly 600 or 400: an executable or write-only secret file is a
    // mistake worth stopping at, and the root exception above relies on it.
    if !matches!(mode & 0o777, 0o600 | 0o400) {
        return Some(format!("mode {:03o}; use 600 or 400", mode & 0o777));
    }
    None
}

/// Reads the token through one open handle. Opening refuses a symlink as
/// the last component (`O_NOFOLLOW`, checked by the kernel at open, not
/// by an earlier lookup; only links that stay inside the file's directory,
/// as in a Kubernetes Secret volume, are resolved first, see
/// [`read_secret_file`]) and does not block on a FIFO (`O_NONBLOCK`). Type,
/// size, owner and mode are then read from that same descriptor (`fstat`),
/// so the file cannot be swapped between the checks and the read, and the
/// read is capped at [`MAX_TOKEN_FILE`] + 1 bytes whatever the file claims.
fn read_token_file(p: &Path) -> Result<Zeroizing<String>, ClientError> {
    read_secret_file(p, "token file").map_err(|e| {
        // The two variables have nearly the same name, and what is said
        // here goes to logs.
        let is_token = !p.exists() && p.as_os_str().as_encoded_bytes().starts_with(b"pgw_");
        ClientError::Setup(match is_token {
            true => format!(
                "--token-file and ${TOKEN_FILE_ENV} take the path of a file, not the token; a token itself goes into ${TOKEN_ENV}"
            ),
            false => e,
        })
    })
}

/// Reads a small secret file (API token, password) with the rules of
/// [`token_file_problem`]; `what` names it in errors. Errors never contain
/// the file's contents. Shared with the installer's password files.
pub fn read_secret_file(p: &Path, what_file: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    let err = |what: &dyn std::fmt::Display| format!("{what_file} {}: {what}", p.display());
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let f = match opts.open(p) {
        Ok(f) => f,
        // A Kubernetes Secret key is a symlink (`key -> ..data/key`,
        // `..data -> ..<timestamp>`) so the kubelet can swap all keys at
        // once. Such a chain is followed only while it stays inside the
        // file's own directory and every link is owned by root or by the
        // effective user; the file it ends at is then opened without
        // following links and checked like any other.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            let euid = rustix::process::geteuid().as_raw();
            let real = resolve_within_dir(p, euid).map_err(|why| err(&why))?;
            opts.open(&real).map_err(|e| err(&e))?
        }
        Err(e) => return Err(err(&e)),
    };
    let meta = f.metadata().map_err(|e| err(&e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        if let Some(why) =
            token_file_problem(meta.is_file(), meta.len(), meta.uid(), meta.mode(), euid)
        {
            return Err(err(&why));
        }
    }
    #[cfg(not(unix))]
    if !meta.is_file() || meta.len() > MAX_TOKEN_FILE {
        return Err(err(&"not a small regular file"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    f.take(MAX_TOKEN_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| err(&e))?;
    if buf.len() as u64 > MAX_TOKEN_FILE {
        return Err(err(&"too large"));
    }
    let text = std::str::from_utf8(&buf).map_err(|_| err(&"not UTF-8 text"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Follows the symbolic links in `p` that stay inside `p`'s directory
/// (relative targets made only of plain names, no `..`, no absolute path),
/// each owned by root or `euid`, at most 8 of them. Returns a path whose
/// components below that directory are not links at the time of the check.
/// Anything else (a link out of the directory, one owned by another user,
/// a loop) is refused.
#[cfg(unix)]
fn resolve_within_dir(p: &Path, euid: u32) -> Result<PathBuf, String> {
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = p.file_name().ok_or("names no file")?;
    let mut rel: Vec<OsString> = vec![name.to_owned()];
    for _ in 0..8 {
        let mut cur = dir.clone();
        let mut link_at = None;
        for (i, c) in rel.iter().enumerate() {
            cur.push(c);
            let m = std::fs::symlink_metadata(&cur).map_err(|e| e.to_string())?;
            if m.file_type().is_symlink() {
                if m.uid() != 0 && m.uid() != euid {
                    return Err(format!(
                        "is a symbolic link owned by uid {}; give the file itself",
                        m.uid()
                    ));
                }
                link_at = Some((i, std::fs::read_link(&cur).map_err(|e| e.to_string())?));
                break;
            }
        }
        let Some((i, target)) = link_at else {
            return Ok(cur);
        };
        let mut parts = Vec::new();
        for c in target.components() {
            match c {
                Component::Normal(n) => parts.push(n.to_owned()),
                _ => {
                    return Err(
                        "is a symbolic link that leaves its directory; give the file itself".into(),
                    );
                }
            }
        }
        let mut next = rel[..i].to_vec();
        next.extend(parts);
        next.extend(rel[i + 1..].iter().cloned());
        rel = next;
    }
    Err("has too many symbolic links".into())
}

/// An answer: status and the (bounded) body.
pub struct Answer {
    pub status: StatusCode,
    pub body: Bytes,
}

// The body can hold a whole configuration; Debug shows only its size.
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Answer({}, {} bytes)", self.status, self.body.len())
    }
}

impl Answer {
    /// The body as JSON; an empty body is `null`.
    pub fn json(&self) -> Result<serde_json::Value, ClientError> {
        if self.body.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&self.body).map_err(|_| {
            ClientError::Transport(format!(
                "the management API answered HTTP {} with a body that is not JSON; \
                 is the URL the admin panel's address?",
                self.status.as_u16()
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
    /// `unix:/path`: a local socket (root's); the host field holds the path.
    Unix,
}

/// A management API client. Cheap to clone.
#[derive(Clone)]
pub struct Client {
    scheme: Scheme,
    host: String,
    port: u16,
    token: Arc<Zeroizing<String>>,
    tls: Option<Arc<rustls::ClientConfig>>,
    /// Why nothing can be asked ([`Client::unusable`]).
    unusable: Option<Arc<str>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Client({})", self.place())
    }
}

/// Whether `host` (as in a URL authority) is a loopback address.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

impl Client {
    /// Where the address or the token is missing: `why` is the answer to
    /// every call. A command says first what is wrong with itself this way.
    pub fn unusable(why: &ClientError) -> Self {
        Self {
            scheme: Scheme::Unix,
            host: String::new(),
            port: 0,
            token: Arc::default(),
            tls: None,
            unusable: Some(why.to_string().into()),
        }
    }

    pub fn new(target: &Target) -> Result<Self, ClientError> {
        if let Some(path) = target.url.strip_prefix("unix:") {
            if !path.starts_with('/') {
                return Err(ClientError::Setup(format!(
                    "management URL {}: give unix:/absolute/path",
                    target.url
                )));
            }
            return Ok(Self {
                scheme: Scheme::Unix,
                host: path.to_owned(),
                port: 0,
                token: Arc::new(target.token.clone()),
                tls: None,
                unusable: None,
            });
        }
        let shown = ployrix_gateway_config::without_credentials(&target.url);
        let uri: Uri = target
            .url
            .parse()
            .map_err(|e| ClientError::Setup(format!("management URL {shown}: {e}")))?;
        let scheme = match uri.scheme_str() {
            Some("http") => Scheme::Http,
            Some("https") => Scheme::Https,
            _ => {
                return Err(ClientError::Setup(format!(
                    "management URL {shown}: use http://127.0.0.1:<port> or https://<host>"
                )));
            }
        };
        // `https://user:pass@host` would put a credential where it is
        // logged and shown; the token is the only credential.
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(ClientError::Setup(
                "management URL: credentials in the URL are not accepted; use an API token".into(),
            ));
        }
        if uri.path() != "/" && !uri.path().is_empty() || uri.query().is_some() {
            return Err(ClientError::Setup(format!(
                "management URL {shown}: give only scheme, host and port"
            )));
        }
        let host = uri
            .host()
            .ok_or_else(|| ClientError::Setup(format!("management URL {shown}: no host")))?
            .to_owned();
        let port = uri.port_u16().unwrap_or(match scheme {
            Scheme::Http | Scheme::Unix => 80,
            Scheme::Https => 443,
        });
        if scheme == Scheme::Http && !is_loopback(&host) {
            return Err(ClientError::Setup(format!(
                "refusing to send an API token over plain HTTP to {host}; use https://"
            )));
        }
        let tls = match scheme {
            Scheme::Http | Scheme::Unix => None,
            Scheme::Https => Some(tls_config(target.ca_file.as_deref())?),
        };
        Ok(Self {
            scheme,
            host,
            port,
            token: Arc::new(target.token.clone()),
            tls,
            unusable: None,
        })
    }

    pub async fn get(&self, path: &str) -> Result<Answer, ClientError> {
        self.call(Method::GET, path, None).await
    }

    /// A request whose answer must be a success; error answers become
    /// [`ClientError::Api`] with the API's message.
    pub async fn ok(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| ClientError::Setup(e.to_string()))?;
        let a = self.call(method, path, bytes).await?;
        if a.status.is_success() {
            return a.json();
        }
        let j = a.json().unwrap_or(serde_json::Value::Null);
        let message = j["error"]
            .as_str()
            .or_else(|| j["message"].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("the panel answered {}", a.status));
        Err(ClientError::Api {
            status: a.status.as_u16(),
            message: sanitize(&message),
        })
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Answer, ClientError> {
        self.call_typed(method, path, body, "application/json", TIMEOUT)
            .await
    }

    /// A request whose body is not JSON (a site archive), with its own
    /// content type and time limit.
    pub async fn call_typed(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: &'static str,
        limit: Duration,
    ) -> Result<Answer, ClientError> {
        if !path.starts_with("/api/v1/") {
            return Err(ClientError::Setup(format!(
                "not a management API path: {path}"
            )));
        }
        tokio::time::timeout(limit, self.call_inner(method, path, body, content_type))
            .await
            .map_err(|_| {
                ClientError::Transport(format!(
                    "management API {}:{}: no answer in {} s",
                    self.host,
                    self.port,
                    limit.as_secs()
                ))
            })?
    }

    async fn call_inner(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: &'static str,
    ) -> Result<Answer, ClientError> {
        let (resp, _conn) = self
            .send(method, path, body, content_type, "application/json")
            .await?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| self.transport(&e))?
            .to_bytes();
        Ok(Answer { status, body })
    }

    fn transport(&self, e: &dyn std::fmt::Display) -> ClientError {
        ClientError::Transport(format!("management API {}: {e}", self.place()))
    }

    /// Where the API is, for messages.
    fn place(&self) -> String {
        match self.scheme {
            Scheme::Unix => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    /// Connects, sends one request and answers its head; the body is read
    /// by the caller while the returned connection guard lives.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: &'static str,
        accept: &'static str,
    ) -> Result<(http::Response<hyper::body::Incoming>, Conn), ClientError> {
        if let Some(why) = &self.unusable {
            return Err(ClientError::Setup(why.to_string()));
        }
        if self.scheme == Scheme::Unix {
            let (send, conn) = self.connect_unix().await?;
            return self
                .request(send, conn, method, path, body, content_type, accept)
                .await;
        }
        let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| self.transport(&e))?;
        // Plain HTTP is allowed for loopback only. The name was checked in
        // `new`; the address it resolved to is checked here, so a resolver
        // that maps `localhost` elsewhere cannot receive the token.
        if self.scheme == Scheme::Http {
            let peer = tcp.peer_addr().map_err(|e| self.transport(&e))?;
            if !peer.ip().to_canonical().is_loopback() {
                return Err(ClientError::Setup(format!(
                    "{} resolved to {}, not a loopback address; refusing plain HTTP",
                    self.host,
                    peer.ip()
                )));
            }
        }
        let (send, conn) = match (&self.tls, self.scheme) {
            (Some(cfg), Scheme::Https) => {
                let name = ServerName::try_from(
                    self.host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_owned(),
                )
                .map_err(|e| self.transport(&e))?;
                let tls = tokio_rustls::TlsConnector::from(cfg.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| self.transport(&e))?;
                handshake(tls).await.map_err(|e| self.transport(&e))?
            }
            _ => handshake(tcp).await.map_err(|e| self.transport(&e))?,
        };
        self.request(send, conn, method, path, body, content_type, accept)
            .await
    }

    /// Root's socket: refused with a hint when this user may not open it.
    #[cfg(unix)]
    async fn connect_unix(
        &self,
    ) -> Result<(hyper::client::conn::http1::SendRequest<Full<Bytes>>, Conn), ClientError> {
        let s = tokio::net::UnixStream::connect(&self.host)
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => ClientError::Setup(format!(
                    "{}: only root may manage this server here; run the command with sudo",
                    self.host
                )),
                _ => self.transport(&e),
            })?;
        handshake(s).await.map_err(|e| self.transport(&e))
    }

    #[cfg(not(unix))]
    async fn connect_unix(
        &self,
    ) -> Result<(hyper::client::conn::http1::SendRequest<Full<Bytes>>, Conn), ClientError> {
        Err(ClientError::Setup(
            "unix: addresses need a Unix system".into(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        mut send: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        conn: Conn,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: &'static str,
        accept: &'static str,
    ) -> Result<(http::Response<hyper::body::Incoming>, Conn), ClientError> {
        let host = match (self.scheme, self.port) {
            (Scheme::Unix, _) => "localhost".to_owned(),
            (Scheme::Http, 80) | (Scheme::Https, 443) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        };
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, host)
            .header(header::ACCEPT, accept);
        // Root's socket needs none: the kernel names the peer.
        if !self.token.is_empty() {
            let mut auth = HeaderValue::try_from(format!("Bearer {}", self.token.as_str()))
                .map_err(|_| ClientError::Setup("the API token is not a valid header".into()))?;
            auth.set_sensitive(true);
            req = req.header(header::AUTHORIZATION, auth);
        }
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, content_type);
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| ClientError::Setup(e.to_string()))?;
        let resp = send
            .send_request(req)
            .await
            .map_err(|e| self.transport(&e))?;
        Ok((resp, conn))
    }

    /// Opens a Server-Sent Events stream (`GET`, `Accept:
    /// text/event-stream`). The head must arrive within `limit`; an error
    /// answer becomes [`ClientError::Api`] with the API's message. The body
    /// is then read chunk by chunk with [`EventStream::chunk`], so a stream
    /// that never ends holds no more than one chunk at a time.
    pub async fn stream(&self, path: &str, limit: Duration) -> Result<EventStream, ClientError> {
        if !path.starts_with("/api/v1/") {
            return Err(ClientError::Setup(format!(
                "not a management API path: {path}"
            )));
        }
        let (resp, conn) = tokio::time::timeout(
            limit,
            self.send(Method::GET, path, None, "", "text/event-stream"),
        )
        .await
        .map_err(|_| {
            ClientError::Transport(format!(
                "management API {}: no answer in {} s",
                self.place(),
                limit.as_secs()
            ))
        })??;
        let status = resp.status();
        if !status.is_success() {
            // An error answer is small; read at most 64 KiB of it.
            let body =
                tokio::time::timeout(limit, Limited::new(resp.into_body(), 64 * 1024).collect())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|b| b.to_bytes())
                    .unwrap_or_default();
            let j: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let message = j["error"]
                .as_str()
                .or_else(|| j["message"].as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("the panel answered {status}"));
            return Err(ClientError::Api {
                status: status.as_u16(),
                message: sanitize(&message),
            });
        }
        Ok(EventStream {
            body: resp.into_body(),
            _conn: conn,
        })
    }
}

/// An open event stream: the body of the answer and its connection, which
/// is closed when this is dropped.
pub struct EventStream {
    body: hyper::body::Incoming,
    _conn: Conn,
}

impl std::fmt::Debug for EventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventStream")
    }
}

impl EventStream {
    /// The next chunk of the body; `None` when the server ended it.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, ClientError> {
        loop {
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(e)) => {
                    return Err(ClientError::Transport(format!(
                        "management API stream: {e}"
                    )));
                }
                Some(Ok(f)) => {
                    if let Ok(data) = f.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

/// Aborts the connection task when the call ends, also when the caller's
/// timeout drops the call midway, so no socket or task outlives it.
struct Conn(tokio::task::JoinHandle<()>);

impl Drop for Conn {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn handshake<S>(
    stream: S,
) -> Result<(hyper::client::conn::http1::SendRequest<Full<Bytes>>, Conn), hyper::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((send, Conn(task)))
}

fn tls_config(ca_file: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, ClientError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(p) = ca_file {
        let certs = CertificateDer::pem_file_iter(p)
            .map_err(|e| ClientError::Setup(format!("CA file {}: {e}", p.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ClientError::Setup(format!("CA file {}: {e}", p.display())))?;
        if certs.is_empty() {
            return Err(ClientError::Setup(format!(
                "CA file {}: no certificates",
                p.display()
            )));
        }
        for c in certs {
            roots
                .add(c)
                .map_err(|e| ClientError::Setup(format!("CA file {}: {e}", p.display())))?;
        }
    }
    #[allow(deprecated)] // ring: the provider the rest of the panel uses
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::Setup(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// What to say to an option that is not known. Of `--option=value` only the
/// option is repeated: the value can be a password or a token.
pub fn unknown_option(word: &str) -> String {
    match word.split_once('=') {
        Some((option, _)) => {
            format!("unknown option {option}=…: write a value as a word of its own")
        }
        None => format!("unknown option {word}"),
    }
}

/// [`unknown_option`] for `--option=value` where the option may be known:
/// `parse` reads it alone, which ends with `needs a value` where it takes one.
pub fn unknown_word<T>(word: &str, parse: impl FnOnce(&str) -> Result<T, String>) -> String {
    let Some((option, _)) = word.split_once('=') else {
        return unknown_option(word);
    };
    match parse(option) {
        Ok(_) => format!("{option} takes no value"),
        Err(e) if e.ends_with(" needs a value") => {
            format!("{option}=…: the value is a word of its own, as in `{option} <value>`")
        }
        Err(e) if e == unknown_option(option) => unknown_option(word),
        // It is not taken, with a value or without.
        Err(e) => e,
    }
}

/// Strips control characters from text an API (or a gateway behind it)
/// returned, so it cannot drive the terminal.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            // Control characters (escape sequences, line breaks that could
            // fake extra output lines), bidirectional marks, overrides and
            // isolates (text that displays in another order than it is)
            // and characters without width (text that hides what it holds)
            // become spaces.
            if drives_or_hides(c) { ' ' } else { c }
        })
        .take(2000)
        .collect()
}

/// [`sanitize`] for text of several lines that is printed to be pasted: its
/// line breaks stay, and no line is cut.
pub fn sanitize_lines(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c != '\n' && drives_or_hides(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn drives_or_hides(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// `v` in one line of JSON for a terminal ([`json_shown`]).
pub fn json_line(v: &serde_json::Value) -> String {
    json_shown(&v.to_string())
}

/// JSON with the characters [`sanitize`] takes out written as escapes: JSON
/// itself asks that only of those below a space. The same document.
pub fn json_shown(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        // Between values; in a text it is an escape already.
        if c != '\n' && drives_or_hides(c) {
            // All of them are in the first 65,536.
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn loopback_hosts_are_recognised() {
        for h in ["127.0.0.1", "localhost", "[::1]", "::1", "LOCALHOST"] {
            assert!(is_loopback(h), "{h}");
        }
        for h in ["10.0.0.1", "example.com", "127.example.com", "[::2]"] {
            assert!(!is_loopback(h), "{h}");
        }
    }

    #[test]
    fn a_token_is_required_and_comes_from_the_environment() {
        let e = Target::resolve(None, None, None, &env_of(&[])).unwrap_err();
        assert!(e.to_string().contains(TOKEN_ENV), "{e}");
        let t = Target::resolve(None, None, None, &env_of(&[(TOKEN_ENV, " abc \n")])).unwrap();
        assert_eq!(t.token.as_str(), "abc");
        assert_eq!(t.url, DEFAULT_URL);
        assert!(!format!("{t:?}").contains("abc"));
    }

    #[test]
    fn plain_http_is_refused_for_remote_hosts() {
        let t = Target::resolve(
            Some("http://admin.example.com:9443"),
            None,
            None,
            &env_of(&[(TOKEN_ENV, "abc")]),
        )
        .unwrap();
        let e = Client::new(&t).unwrap_err();
        assert!(e.to_string().contains("plain HTTP"), "{e}");
        let t = Target::resolve(
            Some("http://127.0.0.1:9443"),
            None,
            None,
            &env_of(&[(TOKEN_ENV, "abc")]),
        )
        .unwrap();
        Client::new(&t).expect("loopback over HTTP is allowed");
    }

    #[test]
    fn urls_with_paths_or_other_schemes_are_refused() {
        for u in [
            "ftp://127.0.0.1",
            "http://127.0.0.1:9443/api",
            "127.0.0.1:9443",
            "https://user:pw@admin.example.com",
            "http://[::1",
            "",
        ] {
            let t = Target::resolve(Some(u), None, None, &env_of(&[(TOKEN_ENV, "abc")])).unwrap();
            assert!(Client::new(&t).is_err(), "{u}");
        }
        // A password is not shown again, whatever else is wrong.
        for u in [
            "https://me:s3cret@admin.example.com",
            "ftp://me:s3cret@admin.example.com",
            "https://me:s3cret @admin.example.com",
            "me:s3cret@admin.example.com",
        ] {
            let t = Target::resolve(Some(u), None, None, &env_of(&[(TOKEN_ENV, "abc")])).unwrap();
            let e = Client::new(&t).unwrap_err().to_string();
            assert!(!e.contains("s3cret"), "{e}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pgw-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("token");
        std::fs::write(&p, "abc\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Target::resolve(None, Some(p.as_path()), None, &env_of(&[])).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let t = Target::resolve(None, Some(p.as_path()), None, &env_of(&[])).unwrap();
        assert_eq!(t.token.as_str(), "abc");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn roots_socket_is_used_only_when_nothing_else_is_given() {
        let dir = std::env::temp_dir().join(format!("pgw-root-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("root.sock");
        let resolve = |url: Option<&str>, env: &dyn Fn(&str) -> Option<String>| {
            Target::resolve_with(url, None, None, env, &sock)
        };
        // Missing: what helps whom.
        let e = resolve(None, &env_of(&[])).unwrap_err().to_string();
        assert!(e.contains("no API token"), "{e}");
        assert!(no_token(Some(&sock), false).contains("with sudo"));
        assert!(no_token(Some(&sock), true).contains("no management service"));
        for of_another in [None, Some(Path::new("/nowhere/root.sock"))] {
            let e = no_token(of_another, false);
            assert!(!e.contains("sudo") && e.contains("--token-file"), "{e}");
        }
        // A plain file where the socket belongs is not a socket.
        std::fs::write(&sock, "x").unwrap();
        assert!(resolve(None, &env_of(&[])).is_err());
        std::fs::remove_file(&sock).unwrap();

        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let t = resolve(None, &env_of(&[])).unwrap();
        assert_eq!(t.url, format!("unix:{}", sock.display()));
        assert!(t.token.is_empty(), "no token over root's socket");
        assert!(Client::new(&t).is_ok());

        // Anything naming another panel or token wins.
        assert!(resolve(Some("https://gw.example.com"), &env_of(&[])).is_err());
        let t = resolve(None, &env_of(&[(TOKEN_ENV, "abc")])).unwrap();
        assert_eq!((t.url.as_str(), t.token.as_str()), (DEFAULT_URL, "abc"));
        // A socket named on purpose needs no token either; a relative
        // path is refused.
        let url = format!("unix:{}", sock.display());
        assert!(resolve(Some(&url), &env_of(&[])).unwrap().token.is_empty());
        let rel =
            Target::resolve_with(Some("unix:root.sock"), None, None, &env_of(&[]), &sock).unwrap();
        assert!(Client::new(&rel).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn token_file_metadata_rules() {
        let ok = |uid, mode| token_file_problem(true, 40, uid, mode, 1000);
        assert_eq!(ok(1000, 0o100600), None);
        assert_eq!(ok(1000, 0o100400), None);
        assert!(ok(1001, 0o100600).unwrap().contains("uid 1001"));
        assert_eq!(
            token_file_problem(true, 40, 1001, 0o100600, 0),
            None,
            "root reads a user's 600 file"
        );
        assert!(
            token_file_problem(true, 40, 1001, 0o100644, 0).is_some(),
            "but not a 644 one"
        );
        assert!(ok(1000, 0o104600).unwrap().contains("setuid"));
        assert!(ok(1000, 0o102600).unwrap().contains("setuid"));
        assert!(ok(1000, 0o100640).unwrap().contains("chmod 600"));
        // Only 600 and 400, for the owner and for root reading another
        // user's file alike.
        for mode in [0o100700, 0o100500, 0o100200, 0o100000] {
            assert!(ok(1000, mode).is_some(), "{mode:o}");
            assert!(
                token_file_problem(true, 40, 1001, mode, 0).is_some(),
                "root exception, {mode:o}"
            );
        }
        assert_eq!(token_file_problem(true, 40, 1001, 0o100400, 0), None);
        assert_eq!(token_file_problem(true, 40, 0, 0o100400, 0), None);
        assert_eq!(
            token_file_problem(true, MAX_TOKEN_FILE, 1000, 0o100600, 1000),
            None,
            "exactly the limit"
        );
        assert!(ok(1000, 0o100606).unwrap().contains("chmod 600"));
        assert!(token_file_problem(false, 40, 1000, 0o600, 1000).is_some());
        assert!(token_file_problem(true, MAX_TOKEN_FILE + 1, 1000, 0o600, 1000).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn token_file_symlinks_special_bits_and_size_are_refused_on_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pgw-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let set =
            |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let real = dir.join("token");
        std::fs::write(&real, "secret-token\n").unwrap();
        set(&real, 0o600);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let e = read_token_file(&link).unwrap_err().to_string();
        assert!(e.contains("symbolic link"), "{e}");
        assert!(!e.contains("secret-token"), "{e}");
        set(&real, 0o4600);
        assert!(read_token_file(&real).is_err());
        set(&real, 0o600);
        assert_eq!(read_token_file(&real).unwrap().as_str(), "secret-token\n");
        let big = dir.join("big");
        std::fs::write(&big, vec![b'a'; MAX_TOKEN_FILE as usize + 1]).unwrap();
        set(&big, 0o600);
        assert!(read_token_file(&big).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A scratch directory that is not group/other-writable and is removed
    /// on drop.
    #[cfg(unix)]
    struct Scratch(PathBuf);

    #[cfg(unix)]
    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let p = std::env::temp_dir().join(format!("pgw-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(p)
        }
        fn file(&self, name: &str, body: &[u8], mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let p = self.0.join(name);
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).unwrap();
            }
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        }
    }

    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_over_four_kib_are_refused_not_truncated() {
        let d = Scratch::new("secret-size");
        let at = d.file("at", &vec![b'a'; MAX_TOKEN_FILE as usize], 0o600);
        assert_eq!(read_secret_file(&at, "password file").unwrap().len(), 4096);
        let over = d.file("over", &vec![b'a'; MAX_TOKEN_FILE as usize + 1], 0o600);
        let e = read_secret_file(&over, "password file").unwrap_err();
        assert!(e.contains("larger than 4096"), "{e}");
        assert!(!e.contains("aaaa"), "{e}");
    }

    /// systemd `LoadCredential=` (`$CREDENTIALS_DIRECTORY/name`, 0400),
    /// Docker secrets (`/run/secrets/name`, `mode: 0400` or 0600) and
    /// Compose bind mounts are plain files.
    #[cfg(unix)]
    #[test]
    fn credential_and_secret_files_mounted_0400_or_0600_are_read() {
        let d = Scratch::new("secret-mounts");
        let systemd = d.file("credentials/admin", b"pw-systemd", 0o400);
        assert_eq!(
            read_secret_file(&systemd, "password file")
                .unwrap()
                .as_str(),
            "pw-systemd"
        );
        let docker = d.file("run-secrets/admin", b"pw-docker\n", 0o600);
        assert_eq!(
            read_secret_file(&docker, "password file").unwrap().as_str(),
            "pw-docker\n"
        );
        let swarm_default = d.file("run-secrets/default", b"x", 0o444);
        assert!(read_secret_file(&swarm_default, "password file").is_err());
    }

    /// The layout the kubelet writes for a Secret volume: the key is a link
    /// to `..data/key`, `..data` a link to a timestamped directory.
    #[cfg(unix)]
    #[test]
    fn kubernetes_secret_volume_links_are_followed_inside_their_directory() {
        use std::os::unix::fs::symlink;
        let d = Scratch::new("secret-k8s");
        d.file("..2026_12_15_10_00_00.1/password", b"pw-k8s", 0o400);
        symlink("..2026_12_15_10_00_00.1", d.0.join("..data")).unwrap();
        symlink("..data/password", d.0.join("password")).unwrap();
        assert_eq!(
            read_secret_file(&d.0.join("password"), "password file")
                .unwrap()
                .as_str(),
            "pw-k8s"
        );
        // The file at the end is still checked.
        d.file("..2026_12_15_10_00_00.1/open", b"x", 0o644);
        symlink("..data/open", d.0.join("open")).unwrap();
        assert!(read_secret_file(&d.0.join("open"), "password file").is_err());
        // Links that leave the directory are refused, absolute or `..`.
        let outside = Scratch::new("secret-k8s-out");
        let target = outside.file("pw", b"elsewhere", 0o600);
        symlink(&target, d.0.join("abs")).unwrap();
        symlink("../x/pw", d.0.join("up")).unwrap();
        for name in ["abs", "up"] {
            let e = read_secret_file(&d.0.join(name), "password file").unwrap_err();
            assert!(e.contains("leaves its directory"), "{name}: {e}");
            assert!(!e.contains("elsewhere"), "{e}");
        }
        // Loops end.
        symlink("loop-b", d.0.join("loop-a")).unwrap();
        symlink("loop-a", d.0.join("loop-b")).unwrap();
        let e = read_secret_file(&d.0.join("loop-a"), "password file").unwrap_err();
        assert!(e.contains("too many"), "{e}");
    }

    #[test]
    fn json_for_a_terminal_has_no_control_characters() {
        let v = serde_json::json!({"p\u{9b}": "/a\u{9b}31m\u{7f}\u{202e}\u{1b}\n\u{feff}é", "n": [1, null]});
        let line = json_line(&v);
        assert!(line.contains("\\u009b31m\\u007f\\u202e"), "{line}");
        assert!(line.contains('é') && !line.chars().any(drives_or_hides));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).expect("json"),
            v
        );
    }

    #[test]
    fn a_document_for_a_terminal_keeps_its_lines() {
        let v = serde_json::json!({"body": "a\n\u{202e}b\u{9b}", "n": [1]});
        let text = serde_json::to_string_pretty(&v).expect("json");
        let shown = json_shown(&text);
        assert_eq!(shown.lines().count(), text.lines().count());
        assert!(!shown.chars().any(|c| c != '\n' && drives_or_hides(c)));
        let read: serde_json::Value = serde_json::from_str(&shown).expect("json");
        assert_eq!(read, v);
    }

    #[test]
    fn text_to_paste_keeps_its_lines_whole() {
        let long = "x".repeat(3_000);
        assert_eq!(
            sanitize_lines(&format!("a\u{1b}[31m\n  - {long}\r\u{202e}")),
            format!("a [31m\n  - {long}  ")
        );
    }

    #[test]
    fn control_characters_are_removed_from_api_messages() {
        assert_eq!(sanitize("bad\u{1b}[31m red"), "bad [31m red");
        assert_eq!(sanitize("a\nb\u{202E}c\u{9b}d"), "a b c d");
        // Marks that reorder text and characters without width.
        for hidden in [
            '\u{061C}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2060}',
            '\u{FEFF}',
        ] {
            assert_eq!(
                sanitize(&format!("pay{hidden}pal")),
                "pay pal",
                "U+{:04X}",
                hidden as u32
            );
        }
    }
}
