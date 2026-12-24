//! The management API and the panel, served by Actix Web on a listener of
//! their own (loopback unless explicitly opened, then HTTPS only). Every
//! answer carries strict security headers; every mutation needs a session
//! with its CSRF token, or an API token.

mod ai_gateway;
mod api;
mod api_gateway;
mod auth;
mod doctor;
mod health;
pub mod mail;
mod modules;
mod sites;
pub mod system;
mod waf;

use crate::gateway::GatewayApi;
use crate::store::Store;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::header::{self, HeaderValue};
use actix_web::{App, HttpResponse, HttpServer, ResponseError, web};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub use auth::{Actor, SESSION_COOKIE_PLAIN, SESSION_COOKIE_SECURE};

include!(concat!(env!("OUT_DIR"), "/panel.rs"));

/// The AI Gateway's paths, served exactly when this build's validation
/// accepts documents that use it: the configuration crate's `ai-gateway`
/// feature decides both, whichever crate's feature turned it on (this
/// crate's own only forwards to it). Without it the paths are not served
/// (404) and the compiler drops their code.
fn ai_gateway_routes(cfg: &mut web::ServiceConfig) {
    if ployrix_gateway_config::ModuleId::AiGateway.built() {
        ai_gateway::routes(cfg);
    }
}

/// Settings of the panel that do not change at run time.
#[derive(Debug, Clone)]
pub struct Panel {
    /// The address users open (`https://admin.example.com`): reset links
    /// and the `Origin` check use it, never the request's Host header.
    pub public_url: String,
    /// Addresses (or networks) allowed to reach the panel; empty: all
    /// that can reach the listener.
    pub allow: Vec<(IpAddr, u8)>,
    /// Proxies whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Vec<IpAddr>,
    /// The Unix socket the gateway forwards the panel's public route to.
    /// Only the gateway's account can connect to it, so its
    /// `X-Forwarded-For` is believed; on the TCP listener it is not
    /// (unless the peer is a trusted proxy).
    pub proxy_socket: Option<std::path::PathBuf>,
    /// Folders the document-root pickers may list (`--browse-root`,
    /// canonical; `admin::browse`). Empty: no browsing.
    pub browse_roots: Vec<std::path::PathBuf>,
    /// The static sites folder (`--sites-dir`); `None`: no uploads.
    pub sites: Option<std::sync::Arc<crate::sites::Sites>>,
    /// Root's socket (`--root-socket`, panel and terminal installations): requests
    /// on it act as the terminal account, without a token, when the kernel
    /// says the peer is `uid`; everyone else is refused on it.
    pub root_socket: Option<RootSocket>,
    /// Whether a TCP listener serves the API (`--listen off`: none).
    pub tcp: bool,
    /// The ports of this machine that belong to the installation itself:
    /// the panel's own and the gateway's admin API. Only an owner has the
    /// gateway listen on one (`guard::Protected::with_own_ports`).
    pub own_ports: Vec<u16>,
    /// Whether the web panel is served (`--no-web`: not), so people sign
    /// in to it.
    pub web: bool,
}

/// Root's Unix socket: who may use it is the peer's uid as the kernel
/// reports it (`SO_PEERCRED` / `getpeereid`), not anything the client says.
#[derive(Debug, Clone)]
pub struct RootSocket {
    pub path: std::path::PathBuf,
    /// 0 in the service; a test's own uid in tests.
    pub uid: u32,
}

/// Put on every connection to root's socket by the listener: whether the
/// kernel-reported peer is the allowed uid.
#[derive(Debug, Clone, Copy)]
pub struct RootPeer {
    pub trusted: bool,
}

/// The address recorded for requests on root's socket (audit, limits).
pub const ROOT_PEER: &str = "local root";

/// `url` with its scheme and host in lowercase, as a browser sends them in
/// `Origin` (both are case-insensitive); the path is left as it is.
pub fn lowercase_origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let host_len = rest.find('/').unwrap_or(rest.len());
    format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        rest[..host_len].to_ascii_lowercase(),
        &rest[host_len..]
    )
}

impl Panel {
    pub fn secure(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    /// The origin (`scheme://host[:port]`) of the public URL.
    pub fn origin(&self) -> &str {
        let rest = self.public_url.split_once("://").map_or("", |(_, r)| r);
        let host_len = rest.find('/').unwrap_or(rest.len());
        let scheme_len = self.public_url.len() - rest.len();
        &self.public_url[..scheme_len + host_len]
    }
}

#[derive(Debug)]
pub struct State {
    pub store: Store,
    pub gateway: GatewayApi,
    pub panel: Panel,
    /// The built panel (index.html and assets), if it was embedded.
    pub assets: Option<&'static [(&'static str, &'static [u8])]>,
    /// The WebAuthn relying party (the panel's public URL).
    pub passkeys: crate::passkey::Passkeys,
    /// The breached-password check for new passwords and sign-ins.
    pub breach: crate::breached::Breach,
    /// Host operations through the installer (`None`: not installed by it).
    pub host: Option<Arc<system::HostOps>>,
    /// Error-page previews of the signed-in sessions (in memory, short-lived).
    pub previews: crate::preview::Previews,
    /// Automatic updates of the country database.
    pub geoip: crate::geoip::Updater,
    /// Resolves the host names a non-owner adds as upstream targets (the
    /// system resolver unless a test stands in).
    pub resolver: crate::guard::Resolver,
    /// Who watched requests, for the audit log.
    pub watching: crate::watching::Ledger,
}

pub type Shared = web::Data<Arc<State>>;

/// An API error: a status and a message for people.
#[derive(Debug)]
pub struct ApiError {
    pub status: actix_web::http::StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status: actix_web::http::StatusCode::from_u16(status)
                .unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR),
            message: message.into(),
        }
    }
    pub fn bad(m: impl Into<String>) -> Self {
        Self::new(400, m)
    }
    pub fn unauthorized() -> Self {
        Self::new(401, "sign in first")
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(403, m)
    }
    pub fn not_found() -> Self {
        Self::new(404, "not found")
    }
    /// The gateway could not be reached. `detail` (which names the socket
    /// or the token file) goes to the admin log; the answer says the same
    /// without the paths of this machine.
    pub fn unreachable(detail: &str) -> Self {
        tracing::warn!(error = %detail, "the gateway is unreachable");
        Self::new(
            502,
            format!("the gateway is unreachable: {}", hide_paths(detail)),
        )
    }
}

/// The one step that ends the refusals of a build without a module the
/// running configuration uses, named wherever such a refusal is answered:
/// every edit of that configuration is refused until those parts are gone.
pub const REMOVE_UNAVAILABLE_HINT: &str = "If the running configuration already holds these parts (it was saved by a build that had the module), every change is refused until they are removed: run `ployrix-gateway config remove-unavailable` (it lists them first), or use \"Remove unavailable parts\" in the panel";

/// [`REMOVE_UNAVAILABLE_HINT`] when `message` is a refusal for a module
/// this build lacks.
pub(crate) fn way_out(message: &str) -> Option<&'static str> {
    (message.contains(ployrix_gateway_config::modules::AI_GATEWAY_NOT_BUILT)
        && !message.contains(REMOVE_UNAVAILABLE_HINT))
    .then_some(REMOVE_UNAVAILABLE_HINT)
}

/// What stands for a path of this machine in an answer.
const A_PATH: &str = "(a path on the server)";
/// What stands before the address of a gateway's admin API in errors.
const ADMIN_API: &str = "gateway admin API ";
/// What stands for where Docker is reached.
const DOCKER: &str = "(the Docker address)";

/// `text` without the file paths of this machine in it: what begins like an
/// absolute path of two or more parts is replaced. Where the panel keeps its
/// files, its socket and the gateway's token is for whoever reads the admin
/// log on the server, not for every account that can make a request fail.
///
/// A path may have spaces in it. One in quotation marks ends with them,
/// any other where errors have it end (`<path>: <why>`), else with its last
/// word that has a slash.
///
/// So is the address of a gateway's admin API ([`ADMIN_API`]).
pub(crate) fn hide_paths(text: &str) -> std::borrow::Cow<'_, str> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(ADMIN_API) {
        let (before, after) = rest.split_at(i + ADMIN_API.len());
        out.push_str(before);
        let end = after.find(": ").unwrap_or(after.len());
        rest = match after[..end].parse::<std::net::SocketAddr>() {
            Ok(_) => {
                out.push_str("(its address)");
                &after[end..]
            }
            Err(_) => after,
        };
    }
    if out.is_empty() {
        return without_paths(text);
    }
    without_paths(&(out + rest)).into_owned().into()
}

fn without_paths(text: &str) -> std::borrow::Cow<'_, str> {
    let mut out = String::new();
    let mut rest = text;
    // Where to go on looking, in `rest`.
    let mut from = 0;
    while let Some(i) = rest[from..].find('/').map(|i| from + i) {
        let before = rest[..i].chars().next_back();
        let begins = before
            .is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '`' | '[' | '='))
            || rest[..i].ends_with("unix://");
        let len = if begins {
            path_len(&rest[i..], before)
        } else {
            0
        };
        if len == 0 {
            from = i + 1;
            continue;
        }
        out.push_str(&rest[..i]);
        out.push_str(A_PATH);
        rest = &rest[i + len..];
        from = 0;
    }
    if out.is_empty() {
        return text.into();
    }
    (out + rest).into()
}

/// How long the path at the start of `text` is, after the character
/// `before` it; 0 when it is none.
fn path_len(text: &str, before: Option<char>) -> usize {
    let closing = |c: char| matches!(c, '"' | '\'' | ')' | '`' | ']' | ':' | ',' | ';' | '.');
    let quoted = before
        .filter(|c| matches!(c, '"' | '\'' | '`'))
        .and_then(|q| {
            // The same mark inside a name has a letter after it, or `\`
            // before.
            text.match_indices(q).map(|(i, _)| i).find(|i| {
                !text[..*i].ends_with('\\')
                    && (text[i + 1..].chars().next())
                        .is_none_or(|c| c.is_whitespace() || closing(c))
            })
        });
    let len = quoted.unwrap_or_else(|| {
        // The last word with a slash; a path or address of its own aside.
        let last = |s: &str, goes_on: bool| {
            let mut end = None;
            let mut at = 0;
            for w in s.split_inclusive(char::is_whitespace) {
                let own = w
                    .trim_start_matches(['"', '\'', '(', '`', '['])
                    .starts_with('/');
                if (at > 0 || goes_on) && (own || w.contains("://")) {
                    break;
                }
                at += w.len();
                if w.contains('/') {
                    end = Some(at - (w.len() - w.trim_end().len()));
                }
            }
            end
        };
        let mut end = text.find(": ").unwrap_or(text.len());
        if end == text.len() {
            end = last(text, false).unwrap_or(end);
        }
        // A name with a colon in it goes on after it.
        while let Some(more) = text
            .get(end + 2..)
            .filter(|_| text[end..].starts_with(": "))
        {
            let part = &more[..more.find(": ").unwrap_or(more.len())];
            match last(part, true) {
                Some(n) if part.len() == more.len() => end += 2 + n,
                Some(_) => end += 2 + part.len(),
                None => break,
            }
        }
        text[..end].trim_end_matches(closing).len()
    });
    let path = &text[..len];
    let parts = path[1..].contains('/') && !path[1..].starts_with(char::is_whitespace);
    if parts { len } else { 0 }
}

/// An answer of the gateway's for `a`: only owners read where a file is
/// that cannot be read, or where Docker is reached.
fn for_reader(a: &Actor, answer: &mut Result<crate::gateway::Answer, String>) {
    if !a.is_owner()
        && let Ok(answer) = answer
        && let Ok(mut doc) = serde_json::from_slice(&answer.body)
    {
        hide_error_paths(&mut doc);
        answer.body = doc.to_string().into();
    }
}

/// Every error in `doc` without the file paths in it, and no `endpoint`,
/// which the errors beside it may name.
fn hide_error_paths(doc: &mut serde_json::Value) {
    use serde_json::Value;
    match doc {
        Value::Object(m) => {
            let endpoint = m.remove("endpoint");
            let endpoint = (endpoint.as_ref().and_then(Value::as_str)).filter(|e| !e.is_empty());
            // An error about its certificate has the name alone.
            let host = endpoint
                .and_then(|e| e.split_once("://"))
                .map(|(_, at)| at.rsplit_once(':').map_or(at, |(host, _)| host))
                .filter(|host| host.len() > 3 && !host.starts_with('/'));
            for (k, v) in m.iter_mut() {
                match v {
                    Value::String(s)
                        if matches!(
                            k.as_str(),
                            "last_error" | "log_error" | "problem" | "message" | "error"
                        ) =>
                    {
                        for e in endpoint.iter().chain(&host) {
                            *s = s.replace(e, DOCKER);
                        }
                        *s = hide_paths(s).into_owned();
                    }
                    v => hide_error_paths(v),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(hide_error_paths),
        _ => {}
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl ResponseError for ApiError {
    fn status_code(&self) -> actix_web::http::StatusCode {
        self.status
    }
    fn error_response(&self) -> HttpResponse {
        match way_out(&self.message) {
            Some(hint) => HttpResponse::build(self.status)
                .json(serde_json::json!({"error": format!("{}. {hint}", self.message)})),
            None => {
                HttpResponse::build(self.status).json(serde_json::json!({"error": self.message}))
            }
        }
    }
}

impl From<crate::store::StoreError> for ApiError {
    fn from(e: crate::store::StoreError) -> Self {
        match e {
            // Messages written for people (validation, conflicts).
            crate::store::StoreError::Other(m) => match hide_paths(&m) {
                std::borrow::Cow::Borrowed(_) => Self::bad(m),
                std::borrow::Cow::Owned(shown) => {
                    tracing::warn!(error = %m, "admin store");
                    Self::bad(shown)
                }
            },
            crate::store::StoreError::Busy => {
                Self::new(503, "the server is busy; try again in a moment")
            }
            other => {
                tracing::error!(error = %other, "admin store");
                Self::new(500, "internal error (see the admin log)")
            }
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// The client's address: the peer, or the first untrusted hop of
/// `X-Forwarded-For` when the peer is a trusted proxy.
pub fn client_ip(req: &actix_web::HttpRequest, panel: &Panel) -> String {
    if req.conn_data::<RootPeer>().is_some() {
        return ROOT_PEER.into();
    }
    let peer = req.peer_addr().map(|a| a.ip());
    if peer.is_none() && panel.proxy_socket.is_some() {
        // Through the gateway's socket: the gateway always writes the client
        // as it resolved it (past its own trusted proxies, such as a CDN) in
        // X-Real-IP; X-Forwarded-For's last hop is the gateway's peer.
        let h = req.headers();
        return h
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                h.get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|x| x.rsplit(',').next())
                    .and_then(|h| h.trim().parse::<IpAddr>().ok())
            })
            .map_or_else(String::new, |ip| ip.to_string());
    }
    if let Some(p) = peer
        && panel.trusted_proxies.contains(&p)
        && let Some(xff) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
    {
        for hop in xff.rsplit(',') {
            if let Ok(ip) = hop.trim().parse::<IpAddr>()
                && !panel.trusted_proxies.contains(&ip)
            {
                return ip.to_string();
            }
        }
    }
    peer.map_or_else(String::new, |p| p.to_string())
}

/// The key part of the per-address throttles for a client address (as
/// [`client_ip`] gives it): an IPv4 address as it is, an IPv6 address as
/// its /64. One IPv6 customer holds at least a /64, so counting each of
/// its addresses alone would hand it a fresh budget per address.
pub fn throttle_address(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!(
                    "{}/64",
                    std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
                )
            }
        },
        _ => ip.to_owned(),
    }
}

fn in_net(ip: IpAddr, (net, bits): (IpAddr, u8)) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits.min(32)))
            };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits.min(128)))
            };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

/// Parses `ip` or `ip/bits`.
pub fn parse_net(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, bits) = s.split_once('/').unwrap_or((s, ""));
    let ip: IpAddr = ip.parse().map_err(|_| format!("{s}: not an address"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = if bits.is_empty() {
        max
    } else {
        bits.parse().map_err(|_| format!("{s}: bad prefix"))?
    };
    if bits > max {
        return Err(format!("{s}: prefix over {max}"));
    }
    Ok((ip, bits))
}

/// Sets a security header unless the handler chose its own value (the
/// error-page preview, which is framed by the panel and has a policy of its
/// own).
fn set(res: &mut ServiceResponse, name: &'static str, value: &'static str) {
    let name = header::HeaderName::from_static(name);
    if !res.headers().contains_key(&name) {
        res.headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
}

/// Builds the server; `tls`: required for any non-loopback listener.
pub fn server(
    state: Arc<State>,
    listen: SocketAddr,
    tls: Option<rustls::ServerConfig>,
) -> std::io::Result<actix_web::dev::Server> {
    server_on(state, Some(listen), tls)
}

/// [`server`] with the TCP listener optional (`--listen off`: root's
/// socket and the gateway's only).
pub fn server_on(
    state: Arc<State>,
    listen: Option<SocketAddr>,
    tls: Option<rustls::ServerConfig>,
) -> std::io::Result<actix_web::dev::Server> {
    serve(state, listen.map_or(Tcp::Off, Tcp::Address), tls)
}

/// [`server`] on a TCP listener that is bound already: whoever chose the
/// port keeps it until the server has it (a port picked and then bound
/// again by address can be taken in between).
pub fn server_listening(
    state: Arc<State>,
    listener: std::net::TcpListener,
    tls: Option<rustls::ServerConfig>,
) -> std::io::Result<actix_web::dev::Server> {
    listener.set_nonblocking(true)?;
    serve(state, Tcp::Listener(listener), tls)
}

/// Where the API is served over TCP.
enum Tcp {
    Off,
    Address(SocketAddr),
    Listener(std::net::TcpListener),
}

/// Root's socket while it is being set up: bound inside a folder only
/// this account can enter (mode 0700 from its creation), given mode 0600
/// there, and only then moved to its place. At no moment can another
/// account connect to it, whatever the umask made of the new socket; a
/// socket bound at its final path would be open with the umask's mode
/// until the mode is set.
#[cfg(unix)]
#[derive(Debug)]
struct PrivateBind {
    listener: Option<std::os::unix::net::UnixListener>,
    /// The private folder, removed once the socket has left it.
    dir: std::path::PathBuf,
    /// Where the socket was bound: what a connection reports as the
    /// address it was accepted on, also after the move.
    bound: std::path::PathBuf,
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl PrivateBind {
    /// How long a private folder is left alone after its last change: far
    /// longer than a start takes from making the folder to listening.
    const SWEEP_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

    fn bind(path: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("--root-socket: a path inside a folder"))?;
        Self::sweep(parent);
        let mut id = [0u8; 6];
        getrandom::fill(&mut id).map_err(|_| std::io::Error::other("no randomness"))?;
        let dir = parent.join(format!(".rs-{}", hex::encode(id)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let bound = dir.join("s");
        let mut this = Self {
            listener: None,
            dir,
            bound,
            path: path.to_path_buf(),
        };
        // On an error `this` is dropped, which removes what was made.
        let listener = std::os::unix::net::UnixListener::bind(&this.bound)?;
        std::fs::set_permissions(&this.bound, std::fs::Permissions::from_mode(0o600))?;
        this.listener = Some(listener);
        Ok(this)
    }

    /// Removes what earlier runs that were killed before [`Drop`] left in
    /// `parent`: folders named as [`Self::bind`] names them (`.rs-` and
    /// twelve hexadecimal digits) that this account owns and that hold
    /// nothing, or only a socket `s` nobody listens on. Links are not
    /// followed, a folder with anything else in it is left as it is, and
    /// so is one whose socket answers (another start under way) or that
    /// changed within the last [`Self::SWEEP_AFTER`]: a second instance
    /// that has made its folder and does not listen yet has an empty
    /// folder, or a socket that refuses, exactly as a dead one. Nothing
    /// here is an error: what cannot be judged or removed stays.
    fn sweep(parent: &std::path::Path) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let me = rustix::process::geteuid().as_raw();
        let Ok(entries) = std::fs::read_dir(parent) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let ours = name
                .to_str()
                .and_then(|n| n.strip_prefix(".rs-"))
                .is_some_and(|id| {
                    id.len() == 12 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
            if !ours {
                continue;
            }
            let dir = entry.path();
            // The entry itself, never what a link in its place names. Its
            // modification time is that of the last entry made in it (the
            // folder's creation, then the socket's); a time that cannot
            // be read or lies in the future counts as just now.
            if !std::fs::symlink_metadata(&dir).is_ok_and(|m| {
                m.is_dir()
                    && m.uid() == me
                    && m.modified()
                        .ok()
                        .and_then(|at| at.elapsed().ok())
                        .is_some_and(|age| age >= Self::SWEEP_AFTER)
            }) {
                continue;
            }
            let Ok(inside) = std::fs::read_dir(&dir) else {
                continue;
            };
            let inside: Vec<_> = inside.flatten().map(|e| e.file_name()).collect();
            let socket = dir.join("s");
            match inside.as_slice() {
                [] => {}
                [one] if one == "s" => {
                    let stale = std::fs::symlink_metadata(&socket)
                        .is_ok_and(|m| m.file_type().is_socket() && m.uid() == me)
                        && std::os::unix::net::UnixStream::connect(&socket)
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);
                    if !stale || std::fs::remove_file(&socket).is_err() {
                        continue;
                    }
                }
                _ => continue,
            }
            // Fails, and leaves the folder, if something appeared in it.
            let _ = std::fs::remove_dir(&dir);
        }
    }

    /// Moves the socket (0600 by now) to its place, over a stale socket
    /// of an earlier run; anything else there is an error.
    fn publish(mut self) -> std::io::Result<std::os::unix::net::UnixListener> {
        clear_stale_socket(&self.path)?;
        std::fs::rename(&self.bound, &self.path)?;
        self.listener
            .take()
            .ok_or_else(|| std::io::Error::other("root's socket is not bound"))
    }
}

#[cfg(unix)]
impl Drop for PrivateBind {
    fn drop(&mut self) {
        // After `publish` the socket is elsewhere and only the folder is
        // left; before it, both go.
        let _ = std::fs::remove_file(&self.bound);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn serve(
    state: Arc<State>,
    listen: Tcp,
    tls: Option<rustls::ServerConfig>,
) -> std::io::Result<actix_web::dev::Server> {
    let proxy_socket = state.panel.proxy_socket.clone();
    let root_socket = state.panel.root_socket.clone();
    if matches!(listen, Tcp::Off) && proxy_socket.is_none() && root_socket.is_none() {
        return Err(std::io::Error::other(
            "no listener: give --listen, --root-socket or --proxy-socket",
        ));
    }
    #[cfg(unix)]
    let root_bind = root_socket
        .as_ref()
        .map(|r| PrivateBind::bind(&r.path))
        .transpose()?;
    let secure = state.panel.secure();
    if let Some(s) = &state.panel.sites {
        state.store.set_sites(s.clone());
    }
    // One live-traffic hub (and at most one sampler) for the process.
    let hub = web::Data::new(crate::traffic::live::Hub::new(state.gateway.clone()));
    let data = web::Data::new(state);
    let srv = HttpServer::new(move || {
        let data = data.clone();
        App::new()
            .app_data(data.clone())
            .app_data(hub.clone())
            .app_data(web::JsonConfig::default().limit(64 * 1024).error_handler(|e, _| {
                ApiError::bad(format!("bad request body: {e}")).into()
            }))
            .app_data(web::PayloadConfig::new(64 * 1024))
            .wrap_fn(move |req, srv| {
                // Root's socket is not a network address: the --allow list
                // does not apply there, only the uid the kernel reports.
                let root_peer = req.conn_data::<RootPeer>().copied();
                let allowed = {
                    let st: Option<&Shared> = req.app_data();
                    match st {
                        _ if root_peer.is_some() => true,
                        Some(st) if !st.panel.allow.is_empty() => {
                            let ip = client_ip(req.request(), &st.panel).parse::<IpAddr>().ok();
                            ip.is_some_and(|ip| st.panel.allow.iter().any(|n| in_net(ip, *n)))
                        }
                        _ => true,
                    }
                };
                let allowed = allowed && root_peer.is_none_or(|p| p.trusted);
                let api = req.path().starts_with("/api/");
                let fut = if allowed {
                    Some(srv.call(req))
                } else {
                    None
                };
                async move {
                    let Some(fut) = fut else {
                        return Err(ApiError::forbidden("this address may not reach the admin panel").into());
                    };
                    let mut res = fut.await?;
                    set(&mut res, "x-content-type-options", "nosniff");
                    set(&mut res, "x-frame-options", "DENY");
                    set(&mut res, "referrer-policy", "no-referrer");
                    set(&mut res, "cross-origin-opener-policy", "same-origin");
                    set(&mut res, "cross-origin-resource-policy", "same-origin");
                    set(&mut res, "permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
                    set(
                        &mut res,
                        "content-security-policy",
                        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
                    );
                    if secure {
                        set(&mut res, "strict-transport-security", "max-age=63072000; includeSubDomains");
                    }
                    if api {
                        set(&mut res, "cache-control", "no-store");
                    }
                    Ok(res)
                }
            })
            .configure(auth::routes)
            // Before api::routes: its /api/v1 scope would answer 404 first.
            .configure(system::routes)
            .configure(modules::routes)
            .configure(api_gateway::routes)
            .configure(doctor::routes)
            .configure(ai_gateway_routes)
            .configure(waf::routes)
            .configure(sites::routes)
            .configure(api::routes)
            .default_service(web::to(api::panel))
    })
    .workers(2)
    .max_connections(1024)
    .client_request_timeout(std::time::Duration::from_secs(15));
    // Before binding: the callback is captured per listener. Only root's
    // socket is bound with `listen_uds`, which calls it; the path is
    // compared as well, so another Unix listener never passes for it. A
    // connection reports the path its listener was bound at
    // ([`PrivateBind`]), not the one it was moved to.
    #[cfg(unix)]
    let srv = {
        let root = root_socket
            .clone()
            .zip(root_bind.as_ref().map(|b| b.bound.clone()));
        srv.on_connect(move |conn, ext| {
            let (Some((root, bound)), Some(s)) =
                (&root, conn.downcast_ref::<actix_web::rt::net::UnixStream>())
            else {
                return;
            };
            let on_root = s
                .local_addr()
                .ok()
                .and_then(|a| a.as_pathname().map(|p| p == bound))
                .unwrap_or(false);
            let uid = s.peer_cred().ok().map(|c| c.uid());
            // Unknown or another socket: marked untrusted, so refused.
            ext.insert(RootPeer {
                trusted: on_root && uid == Some(root.uid),
            });
        })
    };
    let mut srv = match (listen, tls) {
        (Tcp::Address(l), Some(cfg)) => srv.bind_rustls_0_23(l, cfg)?,
        (Tcp::Address(l), None) => srv.bind(l)?,
        (Tcp::Listener(l), Some(cfg)) => srv.listen_rustls_0_23(l, cfg)?,
        (Tcp::Listener(l), None) => srv.listen(l)?,
        (Tcp::Off, _) => srv,
    };
    #[cfg(unix)]
    if let Some(b) = root_bind {
        // 0600 and the service's own account: only it and root can connect;
        // the uid check above is what admits root.
        srv = srv.listen_uds(b.publish()?)?;
    }
    #[cfg(not(unix))]
    if root_socket.is_some() {
        return Err(std::io::Error::other("--root-socket needs a Unix system"));
    }
    #[cfg(unix)]
    if let Some(p) = proxy_socket {
        // Made 0660: the panel's group, which the gateway's account is in.
        use std::os::unix::fs::PermissionsExt;
        clear_stale_socket(&p)?;
        srv = srv.bind_uds(&p)?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o660))?;
    }
    #[cfg(not(unix))]
    if proxy_socket.is_some() {
        return Err(std::io::Error::other("--proxy-socket needs a Unix system"));
    }
    Ok(srv.run())
}

/// Before listening on the gateway's socket: a stale socket from an
/// earlier run is removed; anything else at that path is an error.
#[cfg(unix)]
fn clear_stale_socket(p: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(p),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", p.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn roots_socket_is_never_at_its_path_with_another_mode_than_0600() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        // Socket paths are short on macOS: near the root of /tmp.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/pgw-rs-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..6]
        ));
        std::fs::create_dir(&dir).expect("dir");
        let path = dir.join("root.sock");
        let mode = |p: &std::path::Path| {
            std::fs::symlink_metadata(p)
                .expect("there")
                .permissions()
                .mode()
                & 0o777
        };

        let bind = PrivateBind::bind(&path).expect("bind");
        // Bound, and not yet where anyone looks for it: the socket is in
        // a folder nobody else can enter, with its final mode.
        assert!(
            std::fs::symlink_metadata(&path).is_err(),
            "not at its path yet"
        );
        assert_eq!(bind.bound.parent(), Some(bind.dir.as_path()));
        assert_eq!(mode(&bind.dir), 0o700);
        assert_eq!(mode(&bind.bound), 0o600);
        let (private, bound) = (bind.dir.clone(), bind.bound.clone());

        let listener = bind.publish().expect("publish");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("there")
                .file_type()
                .is_socket()
        );
        assert_eq!(mode(&path), 0o600);
        assert!(!private.exists(), "the private folder is gone");
        // It is the same socket: a client at the path reaches the listener,
        // which still reports where it was bound.
        let _client = std::os::unix::net::UnixStream::connect(&path).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        assert_eq!(
            accepted.local_addr().expect("addr").as_pathname(),
            Some(bound.as_path())
        );

        // A second start replaces the stale socket; a file in its place
        // is left alone and nothing of the attempt stays behind.
        drop(listener);
        PrivateBind::bind(&path)
            .expect("bind")
            .publish()
            .expect("again");
        std::fs::remove_file(&path).expect("remove");
        std::fs::write(&path, b"not a socket").expect("file");
        assert!(PrivateBind::bind(&path).expect("bind").publish().is_err());
        assert_eq!(std::fs::read(&path).expect("kept"), b"not a socket");
        assert_eq!(std::fs::read_dir(&dir).expect("list").count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folders_of_starts_that_were_killed_are_removed_and_nothing_else() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::path::PathBuf::from(format!(
            "/tmp/pgw-sw-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..6]
        ));
        std::fs::create_dir(&dir).expect("dir");
        let path = dir.join("root.sock");
        let private = |name: &str| {
            let d = dir.join(name);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&d)
                .expect("folder");
            d
        };
        // As after two minutes without a change.
        let aged = |p: &std::path::Path| {
            std::fs::File::open(p)
                .and_then(|f| {
                    f.set_modified(
                        std::time::SystemTime::now() - std::time::Duration::from_secs(120),
                    )
                })
                .expect("set the folder's time");
        };
        // Left by a start that was killed: with its socket, which nobody
        // listens on any more, and without one.
        let dead = private(".rs-0123456789ab");
        drop(std::os::unix::net::UnixListener::bind(dead.join("s")).expect("bind"));
        aged(&dead);
        let empty = private(".rs-ba9876543210");
        aged(&empty);
        // Another start between making its folder and listening: the same
        // two shapes, made a moment ago.
        let starting = private(".rs-111111111111");
        let bound_not_listening = private(".rs-222222222222");
        drop(std::os::unix::net::UnixListener::bind(bound_not_listening.join("s")).expect("bind"));
        // Another start under way: its socket answers.
        let live = private(".rs-aaaaaaaaaaaa");
        let _listening = std::os::unix::net::UnixListener::bind(live.join("s")).expect("bind");
        // Not what a start makes: other files inside, a file in the
        // socket's place, another name, a link, a plain file.
        let extra = private(".rs-bbbbbbbbbbbb");
        drop(std::os::unix::net::UnixListener::bind(extra.join("s")).expect("bind"));
        std::fs::write(extra.join("notes"), b"x").expect("file");
        let file_inside = private(".rs-cccccccccccc");
        std::fs::write(file_inside.join("s"), b"not a socket").expect("file");
        let other_name = private(".rs-short");
        let upper = private(".rs-ABCDEF012345");
        let kept = private("kept");
        std::fs::write(kept.join("data"), b"x").expect("file");
        let link = dir.join(".rs-dddddddddddd");
        std::os::unix::fs::symlink(&kept, &link).expect("link");
        let plain = dir.join(".rs-eeeeeeeeeeee");
        std::fs::write(&plain, b"x").expect("file");

        let bind = PrivateBind::bind(&path).expect("bind");
        assert!(!dead.exists() && !empty.exists(), "stale folders are gone");
        assert!(
            starting.exists() && bound_not_listening.join("s").exists(),
            "a folder younger than a minute is left alone"
        );
        assert!(live.join("s").exists(), "a socket that answers is left");
        assert!(extra.join("s").exists() && extra.join("notes").exists());
        assert_eq!(
            std::fs::read(file_inside.join("s")).expect("kept"),
            b"not a socket"
        );
        assert!(other_name.exists() && upper.exists());
        assert!(std::fs::symlink_metadata(&link).expect("link").is_symlink());
        assert!(kept.join("data").exists(), "a link was not followed");
        assert!(plain.is_file());
        assert!(bind.dir.exists(), "its own folder is there");
        drop(bind);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paths_of_this_machine_are_left_out_of_answers() {
        for (said, shown) in [
            (
                "gateway token file /etc/ployrix-gateway/admin-token: No such file or directory (os error 2)",
                "gateway token file (a path on the server): No such file or directory (os error 2)",
            ),
            (
                "gateway admin API /run/ployrix-gateway/admin.sock: Connection refused",
                "gateway admin API (a path on the server): Connection refused",
            ),
            (
                "\"/var/lib/ployrix-gateway-admin/backups/x.pgwb\": not a folder (a link is not followed here)",
                "\"(a path on the server)\": not a folder (a link is not followed here)",
            ),
            (
                "gateway admin API 127.0.0.1:9901: Connection refused",
                "gateway admin API (its address): Connection refused",
            ),
            (
                "a: gateway admin API [::1]:9901: no answer in 5 s; gateway admin API: closed",
                "a: gateway admin API (its address): no answer in 5 s; gateway admin API: closed",
            ),
            // No path: API routes, addresses, plain words.
            (
                "GET /config: 502 Bad Gateway",
                "GET /config: 502 Bad Gateway",
            ),
            (
                "upstream 10.0.0.5:80: Connection refused",
                "upstream 10.0.0.5:80: Connection refused",
            ),
            ("a / b", "a / b"),
            ("", ""),
            (
                "ldaps://dc.corp.test/x/y: refused",
                "ldaps://dc.corp.test/x/y: refused",
            ),
            // Names with spaces, marks and colons in them.
            (
                "/srv/my secrets/ldap.pw: No such file or directory (os error 2)",
                "(a path on the server): No such file or directory (os error 2)",
            ),
            (
                "cannot read '/srv/Ayla's keys/ldap.pw': denied",
                "cannot read '(a path on the server)': denied",
            ),
            (
                "cannot read \"/srv/a \\\"b\\\"/ldap.pw\": denied",
                "cannot read \"(a path on the server)\": denied",
            ),
            (
                "cannot read /srv/team: keys/ldap.pw: denied",
                "cannot read (a path on the server): denied",
            ),
            (
                "reading /srv/a b/c failed",
                "reading (a path on the server) failed",
            ),
            // More than one.
            (
                "/srv/a b/x.pem: does not fit /srv/a b/x.key: no key (see /srv/a/log)",
                "(a path on the server): does not fit (a path on the server): no key (see (a path on the server))",
            ),
            (
                "copy /srv/a/x to /srv/b/y",
                "copy (a path on the server) to (a path on the server)",
            ),
            (
                "/srv/a/x: https://ca.test/dir/new answered HTTP/1.1 400",
                "(a path on the server): https://ca.test/dir/new answered HTTP/1.1 400",
            ),
        ] {
            assert_eq!(hide_paths(said), shown);
        }
        for (endpoint, said, shown) in [
            (
                "unix:///var/run/docker.sock",
                "unix:///var/run/docker.sock: permission denied",
                "(the Docker address): permission denied",
            ),
            (
                "tcp://10.0.0.9:2375",
                "tcp://10.0.0.9:2375: Connection refused",
                "(the Docker address): Connection refused",
            ),
            (
                "https://docker.corp.test:2376",
                "https://docker.corp.test:2376: certificate has expired",
                "(the Docker address): certificate has expired",
            ),
            (
                "https://docker.corp.test:2376",
                "certificate not valid for name \"docker.corp.test\"",
                "certificate not valid for name \"(the Docker address)\"",
            ),
            // One that was in use before.
            (
                "tcp://10.0.0.9:2375",
                "unix:///var/run/docker.sock: permission denied",
                "unix://(a path on the server): permission denied",
            ),
        ] {
            let mut doc = serde_json::json!({"docker": {"endpoint": endpoint, "last_error": said}});
            hide_error_paths(&mut doc);
            assert_eq!(doc, serde_json::json!({"docker": {"last_error": shown}}));
        }
        let mut doc = serde_json::json!({"state": "unreachable",
            "log_error": "cannot read /var/log/waf/audit.log: denied"});
        hide_error_paths(&mut doc);
        assert_eq!(
            doc["log_error"],
            "cannot read (a path on the server): denied"
        );
        let mut doc = serde_json::json!({"providers": [{"id": "x",
            "last_error": {"at": 1, "error": "cannot read /etc/keys/x.key: denied"}}]});
        hide_error_paths(&mut doc);
        assert_eq!(
            doc["providers"][0]["last_error"]["error"],
            "cannot read (a path on the server): denied"
        );
        let mut doc = serde_json::json!({"docker": {"endpoint": "/run/docker.sock",
            "last_error": "/run/docker.sock: denied"}, "ldap_directories": [
            {"id": "/a/b", "last_error": "cannot read \"/etc/gw/bind.pw\": denied"},
            {"id": "c", "last_error": null}],
            "last_rejected": {"errors": [{"path": "/a/b", "message": "/etc/gw/x.pem: denied"}]}});
        hide_error_paths(&mut doc);
        assert_eq!(
            doc,
            serde_json::json!({"docker": {"last_error": "(the Docker address): denied"},
                "ldap_directories": [
                    {"id": "/a/b", "last_error": "cannot read \"(a path on the server)\": denied"},
                    {"id": "c", "last_error": null}],
                "last_rejected": {"errors": [
                    {"path": "/a/b", "message": "(a path on the server): denied"}]}})
        );
        let e = ApiError::unreachable("gateway token file /etc/x/token: denied");
        assert_eq!(e.status.as_u16(), 502);
        assert!(!e.message.contains("/etc/x"), "{}", e.message);
    }

    #[test]
    fn ipv6_clients_are_throttled_by_their_network() {
        for (ip, key) in [
            ("203.0.113.7", "203.0.113.7"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
            ("2001:db8:5:5::1", "2001:db8:5:5::/64"),
            ("2001:db8:5:5:ffff:ffff:ffff:ffff", "2001:db8:5:5::/64"),
            ("2001:db8:5:6::1", "2001:db8:5:6::/64"),
            ("::1", "::/64"),
            ("", ""),
        ] {
            assert_eq!(throttle_address(ip), key, "{ip}");
        }
    }

    #[test]
    fn networks_and_origins() {
        let n = parse_net("10.0.0.0/8").unwrap();
        assert!(in_net("10.1.2.3".parse().unwrap(), n));
        assert!(!in_net("11.0.0.1".parse().unwrap(), n));
        assert!(in_net("::1".parse().unwrap(), parse_net("::1").unwrap()));
        assert!(parse_net("10.0.0.0/33").is_err() && parse_net("x").is_err());
        let p = Panel {
            public_url: "https://admin.example.com:8443/panel".into(),
            allow: vec![],
            trusted_proxies: vec![],
            proxy_socket: None,
            browse_roots: vec![],
            sites: None,
            root_socket: None,
            tcp: true,
            own_ports: vec![],
            web: true,
        };
        assert_eq!(p.origin(), "https://admin.example.com:8443");
        assert!(p.secure());
        assert_eq!(
            lowercase_origin("HTTPS://Admin.Example.COM:8443/Panel"),
            "https://admin.example.com:8443/Panel"
        );
        assert_eq!(
            lowercase_origin("http://127.0.0.1:9443"),
            "http://127.0.0.1:9443"
        );
    }
}
