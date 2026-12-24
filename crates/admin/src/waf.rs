//! The web application firewall's control (ADR G0009): this process, not
//! the gateway, renders the WAF's configuration from the document's route
//! policies with the shared renderer, loads it through the WAF's Caddy
//! admin API on a **Unix socket only**, keeps it loaded (a restarted WAF
//! has only its boot configuration), and reads the WAF's log through the
//! shared parser, which keeps rule ids, variable names, the method and the
//! path without its query, and drops matched data.
//!
//! The order around an apply keeps every route served: before the gateway
//! gets a new document the WAF knows the sites of both the running and the
//! new one; after it, only the new one's (or, when the gateway refused, the
//! running one's again). When the WAF refuses the union because of a site
//! of the running document, the new document alone is tried before the
//! apply fails, so the change that removes that site can go through.
//!
//! An apply never succeeds while the WAF runs and keeps an old
//! configuration: when its admin API does not answer but its health
//! listener does (the data plane is up with stale sites), the apply is
//! refused. Only a WAF that is down as a whole is loaded later.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use ployrix_gateway_config::{GatewayConfig, RouteAction, TargetAddress, WafFailMode};
use ployrix_gateway_waf::log::{LogParser, WafEvent};
use ployrix_gateway_waf::render::{self, AdminListen, RenderConfig, Site};
use ployrix_gateway_waf::{WafSettings, image};
use serde::Serialize;
use serde_json::Value;

use crate::gateway::GatewayApi;

const ADMIN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ADMIN_RESPONSE: usize = 16 * 1024 * 1024;
/// Events kept in memory, newest last.
pub const MAX_EVENTS: usize = 1000;
/// At most this much of the log is read per pass.
const MAX_READ: u64 = 8 * 1024 * 1024;
/// How long the WAF's health listener gets to answer the panel's probe.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);

/// How this process reaches the WAF (the `--waf-*` flags).
#[derive(Debug, Clone)]
pub struct WafOptions {
    /// The WAF's Caddy admin socket (`/run/ployrix-waf/admin.sock` in the
    /// container, a directory shared with this process).
    pub socket: PathBuf,
    /// The WAF's JSON log (`/var/log/ployrix-waf/waf.log` in the container).
    pub log: Option<PathBuf>,
    /// The address the WAF's listeners bind inside its container.
    pub bind: IpAddr,
    /// The gateway's addresses as the WAF sees them: the only clients whose
    /// `X-Forwarded-For` the WAF believes.
    pub trusted_proxies: Vec<(IpAddr, u8)>,
}

/// Where the WAF's configuration stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// No `--waf-admin-socket`: this process does not manage a WAF.
    #[default]
    NotManaged,
    /// Managed, nothing loaded yet.
    Pending,
    /// The WAF runs the configuration rendered last.
    InSync,
    /// The WAF does not answer; loaded again when it does.
    Unreachable,
    /// The WAF refused the configuration (the previous one keeps running).
    Refused,
}

/// What the panel shows of the WAF's configuration.
#[derive(Debug, Clone, Serialize, Default)]
pub struct SyncStatus {
    pub state: SyncState,
    /// Why not in sync; never a secret (Caddy's message or an I/O error).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Unix seconds of the last successful load.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<u64>,
    /// Protected routes in the configuration loaded last.
    pub sites: usize,
    /// Per route: exclusions skipped because their rule is not in the
    /// pinned CRS.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_rules: BTreeMap<String, Vec<u32>>,
    /// Problems reading the WAF's log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_error: Option<String>,
}

#[derive(Debug, Default)]
struct Cursor {
    inode: u64,
    offset: u64,
}

#[derive(Debug, Default)]
struct Events {
    parser: LogParser,
    cursor: Cursor,
    ring: VecDeque<WafEvent>,
}

/// Why a load did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Nothing can be rendered from the document (a site the shared
    /// renderer refuses); nothing was sent.
    Render(String),
    /// Caddy answered 4xx or 5xx: it did not load the configuration (the
    /// previous one keeps running).
    Refused(String),
    /// No answer.
    Unreachable(String),
    /// The admin API does not answer but the WAF's health listener does:
    /// it serves requests with a configuration this process cannot change.
    Stale(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Render(m) => write!(f, "cannot render the WAF's configuration: {m}"),
            Self::Refused(m) => write!(f, "the WAF refused its configuration: {m}"),
            Self::Unreachable(m) => write!(f, "the WAF's admin API does not answer: {m}"),
            Self::Stale(m) => write!(
                f,
                "the WAF is running but its admin API does not answer ({m}); it would keep its old configuration, so nothing was applied: check the admin socket and its permissions, or stop the WAF"
            ),
        }
    }
}

/// The WAF as this process drives it.
#[derive(Debug)]
pub struct WafControl {
    opts: Option<WafOptions>,
    status: Mutex<(SyncStatus, Option<Value>)>,
    events: Mutex<Events>,
    /// A log pass is running (the scheduler never starts a second one, nor
    /// waits for one).
    ingesting: AtomicBool,
}

/// A rendered configuration, the rule ids skipped per route, and how many
/// sites it has.
pub type Rendered = (Value, BTreeMap<String, Vec<u32>>, usize);

/// One site, owned (the renderer borrows).
struct OwnedSite {
    id: String,
    label: String,
    dials: Vec<String>,
    settings: WafSettings,
}

fn dial(a: &TargetAddress) -> Option<String> {
    match a {
        TargetAddress::Ip(s) => Some(s.to_string()),
        TargetAddress::Name { host, port } => Some(format!("{host}:{port}")),
        // Refused for a route with a WAF.
        TargetAddress::Unix(_) | TargetAddress::Https(_) => None,
    }
}

/// The protected routes of `doc`, as sites of the WAF.
fn sites_of(doc: &GatewayConfig) -> Vec<OwnedSite> {
    let default = doc.waf.as_ref().map(|w| w.fail_mode).unwrap_or_default();
    let upstreams = doc.upstreams_by_id();
    doc.waf_routes()
        .filter_map(|(_, r, p)| {
            let RouteAction::Forward { upstream, .. } = &r.action else {
                return None;
            };
            let u = upstreams.get(upstream.as_str())?;
            Some(OwnedSite {
                id: r.id.clone(),
                label: format!("route '{}'", r.id),
                dials: u.targets.iter().filter_map(|t| dial(&t.address)).collect(),
                settings: p.settings(default),
            })
        })
        .collect()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl WafControl {
    /// No WAF managed by this process.
    pub fn off() -> Self {
        Self {
            opts: None,
            status: Mutex::new((SyncStatus::default(), None)),
            events: Mutex::new(Events::default()),
            ingesting: AtomicBool::new(false),
        }
    }

    pub fn new(opts: WafOptions) -> Result<Self, String> {
        if !opts.socket.is_absolute() {
            return Err("--waf-admin-socket: an absolute path".into());
        }
        if opts.log.as_ref().is_some_and(|l| !l.is_absolute()) {
            return Err("--waf-log: an absolute path".into());
        }
        Ok(Self {
            opts: Some(opts),
            status: Mutex::new((
                SyncStatus {
                    state: SyncState::Pending,
                    ..SyncStatus::default()
                },
                None,
            )),
            events: Mutex::new(Events::default()),
            ingesting: AtomicBool::new(false),
        })
    }

    pub fn managed(&self) -> bool {
        self.opts.is_some()
    }

    pub fn options(&self) -> Option<&WafOptions> {
        self.opts.as_ref()
    }

    pub fn status(&self) -> SyncStatus {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .clone()
    }

    fn set(&self, f: impl FnOnce(&mut SyncStatus)) {
        f(&mut self.status.lock().unwrap_or_else(PoisonError::into_inner).0);
    }

    /// The WAF's whole configuration for `doc`, plus the sites of `also`
    /// that `doc` does not have (see the module docs), and the rule ids
    /// skipped per route.
    pub fn render(
        &self,
        doc: &GatewayConfig,
        also: Option<&GatewayConfig>,
    ) -> Result<Rendered, String> {
        let opts = self.opts.as_ref().ok_or("no WAF is managed")?;
        let mut sites = sites_of(doc);
        if let Some(other) = also {
            for s in sites_of(other) {
                if !sites.iter().any(|x| x.id == s.id) {
                    sites.push(s);
                }
            }
        }
        let endpoint = doc.waf.as_ref();
        let port = endpoint
            .and_then(|w| w.address.port())
            .unwrap_or(image::SITES_PORT);
        let health = endpoint.map_or(image::HEALTH_PORT, |w| w.health_port);
        let at = |p: u16| match opts.bind {
            IpAddr::V4(a) => format!("{a}:{p}"),
            IpAddr::V6(a) => format!("[{a}]:{p}"),
        };
        let cfg = RenderConfig {
            sites_listen: at(port),
            health_listen: at(health),
            trusted_proxies: opts
                .trusted_proxies
                .iter()
                .map(|(ip, bits)| format!("{ip}/{bits}"))
                .collect(),
            // The standalone WAF runs under its own uid and shares a group
            // with this process (deploy/waf): socket 0660, log 0640.
            admin: AdminListen::UnixGroup,
            site_header: endpoint
                .map_or_else(|| render::SITE_HEADER.to_owned(), |w| w.site_header.clone()),
        };
        let borrowed: Vec<Site<'_>> = sites
            .iter()
            .map(|s| Site {
                id: &s.id,
                label: &s.label,
                upstreams: &s.dials,
                settings: &s.settings,
            })
            .collect();
        let (value, skipped) = render::render(&borrowed, &cfg).map_err(|e| e.0)?;
        Ok((value, skipped, sites.len()))
    }

    /// Renders and loads; the status follows the outcome.
    async fn load_for(
        &self,
        doc: &GatewayConfig,
        also: Option<&GatewayConfig>,
    ) -> Result<(), LoadError> {
        let (value, skipped, sites) = self.render(doc, also).map_err(LoadError::Render)?;
        let r = self.load(&value).await;
        let mut g = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        match &r {
            Ok(()) => {
                g.0.state = SyncState::InSync;
                g.0.last_error = None;
                g.0.loaded_at = Some(now());
                g.0.sites = sites;
                g.0.skipped_rules = skipped;
                g.1 = Some(value);
            }
            Err(e) => {
                g.0.state = match e {
                    LoadError::Unreachable(_) | LoadError::Stale(_) => SyncState::Unreachable,
                    LoadError::Render(_) | LoadError::Refused(_) => SyncState::Refused,
                };
                g.0.last_error = Some(e.to_string());
            }
        }
        r
    }

    /// Before the gateway gets `new`: the WAF must know every route it may
    /// see in the meantime. A WAF that refuses (or a document that cannot
    /// be rendered) stops the apply, after the new document alone was tried
    /// when the union was refused. So does a WAF whose admin API does not
    /// answer while its health listener does ([`LoadError::Stale`]). A WAF
    /// that is down as a whole does not: its routes answer 503 or go to
    /// their applications until it is back and reconciled.
    pub async fn before_push(&self, new: &GatewayConfig, gw: &GatewayApi) -> Result<(), LoadError> {
        if !self.managed() {
            return Ok(());
        }
        let running = running_document(gw).await;
        let r = match self.load_for(new, running.as_ref()).await {
            // A site of the running document may be the one refused (an
            // image update, a site the WAF no longer takes): the apply that
            // removes it must not be blocked by it.
            Err(LoadError::Refused(_) | LoadError::Render(_))
                if running.as_ref().is_some_and(|r| has_other_sites(r, new)) =>
            {
                tracing::warn!(
                    "the WAF refused the running and the new sites together; trying the new ones alone"
                );
                self.load_for(new, None).await
            }
            r => r,
        };
        match r {
            Ok(()) => Ok(()),
            Err(LoadError::Unreachable(m)) => {
                let endpoint = new
                    .waf
                    .as_ref()
                    .or_else(|| running.as_ref().and_then(|r| r.waf.as_ref()));
                if let Some(e) = endpoint
                    && health_answers(e).await
                {
                    let e = LoadError::Stale(m);
                    self.set(|s| s.last_error = Some(e.to_string()));
                    return Err(e);
                }
                tracing::warn!(error = %m, "the WAF does not answer; its configuration is loaded when it does");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// [`Self::before_push`] without loading anything, for a dry run: `new`
    /// must render (alone: when the running sites together with it do not,
    /// `before_push` tries it alone), and a WAF whose admin API does not
    /// answer while its health listener does is [`LoadError::Stale`], as the
    /// apply finds it. Whether the WAF accepts the configuration is known
    /// only by loading it. The sync status is left as it is.
    ///
    /// Only the running document's health listener is probed: a dry run
    /// sends nothing, so it must not connect to an address and port the
    /// caller wrote (a probe of any internal port, answered in one bit).
    /// `Ok(false)` when the probe was needed but the submitted endpoint is
    /// not the running one, so the health listener was not checked.
    pub async fn check(&self, new: &GatewayConfig, gw: &GatewayApi) -> Result<bool, LoadError> {
        if !self.managed() {
            return Ok(true);
        }
        self.render(new, None).map_err(LoadError::Render)?;
        match self.config().await {
            Ok(_) => Ok(true),
            Err(LoadError::Unreachable(m)) => {
                let running = running_document(gw).await;
                let running = running.as_ref().and_then(|r| r.waf.as_ref());
                if let Some(n) = &new.waf
                    && !running.is_some_and(|r| same_health_listener(n, r))
                {
                    return Ok(false);
                }
                match running {
                    Some(e) if health_answers(e).await => Err(LoadError::Stale(m)),
                    _ => Ok(true),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// After the gateway answered: the WAF keeps only the running
    /// document's sites.
    pub async fn after_push(&self, applied: Option<&GatewayConfig>, gw: &GatewayApi) {
        if !self.managed() {
            return;
        }
        let r = match applied {
            Some(doc) => self.load_for(doc, None).await,
            None => match running_document(gw).await {
                Some(doc) => self.load_for(&doc, None).await,
                None => return,
            },
        };
        if let Err(e) = r {
            tracing::warn!(error = %e, "the WAF's configuration is not in line with the gateway yet");
        }
    }

    /// Loads the running document's configuration when the WAF runs
    /// something else (it restarted, or a load was missed). `Ok(true)` when
    /// it loaded. Callers hold the apply lock.
    pub async fn reconcile(&self, gw: &GatewayApi, force: bool) -> Result<bool, LoadError> {
        if !self.managed() {
            return Ok(false);
        }
        let Some(doc) = running_document(gw).await else {
            return Ok(false);
        };
        let (wanted, _, _) = self.render(&doc, None).map_err(LoadError::Render)?;
        if !force {
            match self.config().await {
                Ok(running) if running == wanted => {
                    self.set(|s| {
                        s.state = SyncState::InSync;
                        s.last_error = None;
                    });
                    return Ok(false);
                }
                Ok(_) => {}
                Err(e) => {
                    self.set(|s| {
                        s.state = SyncState::Unreachable;
                        s.last_error = Some(e.to_string());
                    });
                    return Err(e);
                }
            }
        }
        self.load_for(&doc, None).await.map(|()| true)
    }

    /// `POST /load`: replaces the WAF's configuration atomically.
    async fn load(&self, doc: &Value) -> Result<(), LoadError> {
        let body = serde_json::to_vec(doc).map_err(|e| LoadError::Render(e.to_string()))?;
        let (status, body) = self.request(Method::POST, "/load", Some(body)).await?;
        match status.as_u16() {
            200 => Ok(()),
            // Caddy answers 500 when a module fails to provision: it did not
            // load the configuration, whatever the cause.
            s @ 400..=599 => Err(LoadError::Refused(format!(
                "HTTP {s}: {}",
                render::error_text(&body)
            ))),
            s => Err(LoadError::Unreachable(format!(
                "HTTP {s}: {}",
                render::error_text(&body)
            ))),
        }
    }

    /// `GET /config/`: what the WAF runs.
    pub async fn config(&self) -> Result<Value, LoadError> {
        let (status, body) = self.request(Method::GET, "/config/", None).await?;
        if !status.is_success() {
            return Err(LoadError::Unreachable(format!("HTTP {status}")));
        }
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&body).map_err(|e| LoadError::Unreachable(e.to_string()))
    }

    #[cfg(unix)]
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(http::StatusCode, Bytes), LoadError> {
        let opts = self
            .opts
            .as_ref()
            .ok_or_else(|| LoadError::Unreachable("no WAF is managed".into()))?;
        let unreachable = |e: String| LoadError::Unreachable(e);
        let fut = async {
            let stream = tokio::net::UnixStream::connect(&opts.socket)
                .await
                .map_err(|e| unreachable(format!("{}: {e}", opts.socket.display())))?;
            let (mut send, conn) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .map_err(|e| unreachable(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                // Caddy accepts this Host on its Unix-socket admin listener.
                .header(header::HOST, "localhost")
                .header(header::ACCEPT, "application/json");
            if body.is_some() {
                req = req.header(header::CONTENT_TYPE, "application/json");
            }
            let req = req
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .map_err(|e| unreachable(e.to_string()))?;
            let resp = send
                .send_request(req)
                .await
                .map_err(|e| unreachable(e.to_string()))?;
            let status = resp.status();
            let body = Limited::new(resp.into_body(), MAX_ADMIN_RESPONSE)
                .collect()
                .await
                .map_err(|e| unreachable(e.to_string()))?
                .to_bytes();
            Ok((status, body))
        };
        tokio::time::timeout(ADMIN_TIMEOUT, fut)
            .await
            .map_err(|_| unreachable("no answer in 30 s".into()))?
    }

    #[cfg(not(unix))]
    async fn request(
        &self,
        _: Method,
        _: &str,
        _: Option<Vec<u8>>,
    ) -> Result<(http::StatusCode, Bytes), LoadError> {
        Err(LoadError::Unreachable(
            "the WAF's admin API is a Unix socket".into(),
        ))
    }

    /// Starts a log pass on a blocking thread unless one is running; never
    /// waits for it (a log the WAF made slow to read cannot hold up the
    /// reconcile loop).
    pub fn ingest_in_background(self: &Arc<Self>) {
        if self.ingesting.swap(true, Ordering::AcqRel) {
            return;
        }
        let w = self.clone();
        tokio::task::spawn_blocking(move || {
            w.ingest();
            w.ingesting.store(false, Ordering::Release);
        });
    }

    /// Reads what the WAF logged since the last pass into the bounded event
    /// list. Blocking file I/O: called from a blocking task. The log lives
    /// in a directory the WAF writes, so it is opened without following a
    /// link and without blocking, and must be a regular file with one link.
    pub fn ingest(&self) {
        let Some(path) = self.opts.as_ref().and_then(|o| o.log.as_deref()) else {
            return;
        };
        let mut ev = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let ev = &mut *ev;
        match read_new_lines(path, &mut ev.cursor) {
            Ok(lines) => {
                for line in lines {
                    if let Some(e) = ev.parser.feed(&line) {
                        if ev.ring.len() == MAX_EVENTS {
                            ev.ring.pop_front();
                        }
                        ev.ring.push_back(e);
                    }
                }
                self.set(|s| s.log_error = None);
            }
            Err(e) => {
                let m = format!("{}: {e}", path.display());
                self.set(|s| s.log_error = Some(m));
            }
        }
    }

    /// The newest events first, at most `limit`, optionally of one route.
    pub fn events(&self, limit: usize, route: Option<&str>) -> Vec<WafEvent> {
        let ev = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        ev.ring
            .iter()
            .rev()
            .filter(|e| route.is_none_or(|r| e.site == r))
            .take(limit)
            .cloned()
            .collect()
    }
}

/// The document the gateway runs (`None`: unreachable or none yet).
pub async fn running_document(gw: &GatewayApi) -> Option<GatewayConfig> {
    let a = gw.get("/config").await.ok()?;
    if !a.status.is_success() {
        return None;
    }
    serde_json::from_slice(&a.body).ok()
}

/// Whether `running` protects routes `new` does not: then the union of the
/// two is not the new document's configuration alone.
fn has_other_sites(running: &GatewayConfig, new: &GatewayConfig) -> bool {
    let new = sites_of(new);
    sites_of(running)
        .iter()
        .any(|s| !new.iter().any(|n| n.id == s.id))
}

/// Whether `a` and `b` name the same health listener (address and port).
fn same_health_listener(
    a: &ployrix_gateway_config::WafEndpoint,
    b: &ployrix_gateway_config::WafEndpoint,
) -> bool {
    a.address == b.address && a.health_port == b.health_port
}

/// Whether the WAF's health listener (the endpoint's address, its health
/// port) answers 200: its data plane is up.
async fn health_answers(e: &ployrix_gateway_config::WafEndpoint) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = e.health_port;
    let probe = async {
        let addrs: Vec<std::net::SocketAddr> = match &e.address {
            TargetAddress::Ip(a) => vec![std::net::SocketAddr::new(a.ip(), port)],
            TargetAddress::Name { host, .. } => tokio::net::lookup_host((host.as_str(), port))
                .await
                .ok()?
                .collect(),
            TargetAddress::Unix(_) | TargetAddress::Https(_) => return None,
        };
        let addr = *addrs.first()?;
        let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .ok()?;
        let mut buf = [0u8; 16];
        let mut n = 0;
        while n < 12 {
            let m = s.read(&mut buf[n..]).await.ok()?;
            if m == 0 {
                break;
            }
            n += m;
        }
        Some(buf[..n].starts_with(b"HTTP/1.1 200") || buf[..n].starts_with(b"HTTP/1.0 200"))
    };
    matches!(
        tokio::time::timeout(HEALTH_TIMEOUT, probe).await,
        Ok(Some(true))
    )
}

/// Opens the log without following a link at its name and without blocking
/// (a FIFO), and refuses anything but a regular file with a single link.
fn open_log(path: &Path) -> std::io::Result<Option<(std::fs::File, std::fs::Metadata)>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // ELOOP: the name is a symbolic link.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(std::io::Error::other(
                "is a symbolic link, not the WAF's log file",
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("is not a regular file"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
        return Err(std::io::Error::other("has more than one link"));
    }
    Ok(Some((f, meta)))
}

/// Complete lines appended to `path` since `cursor`. A new file (Caddy
/// rolled it) is read from its start; a line longer than [`MAX_READ`] is
/// skipped.
fn read_new_lines(path: &Path, cursor: &mut Cursor) -> std::io::Result<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let Some((mut f, meta)) = open_log(path)? else {
        return Ok(Vec::new());
    };
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let inode = 0;
    if inode != cursor.inode || meta.len() < cursor.offset {
        *cursor = Cursor { inode, offset: 0 };
    }
    if meta.len() == cursor.offset {
        return Ok(Vec::new());
    }
    f.seek(SeekFrom::Start(cursor.offset))?;
    let mut buf = Vec::new();
    f.take(MAX_READ).read_to_end(&mut buf)?;
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
        if buf.len() as u64 >= MAX_READ {
            cursor.offset += buf.len() as u64;
        }
        return Ok(Vec::new());
    };
    cursor.offset += last_nl as u64 + 1;
    Ok(String::from_utf8_lossy(&buf[..last_nl])
        .lines()
        .map(str::to_owned)
        .collect())
}

/// Keeps the WAF in line with the running document (every 10 s, under the
/// apply lock) and reads its log (every 2 s).
pub async fn schedule(st: Arc<crate::web::State>) {
    let Some(w) = st.gateway.waf().filter(|w| w.managed()).cloned() else {
        return;
    };
    let mut tick: u32 = 0;
    loop {
        if tick.is_multiple_of(5) {
            let _one_at_a_time = st.store.lock_apply().await;
            match w.reconcile(&st.gateway, false).await {
                Ok(true) => tracing::info!("the WAF's configuration was loaded again"),
                Ok(false) => {}
                Err(e) => tracing::debug!(error = %e, "WAF reconcile"),
            }
        }
        w.ingest_in_background();
        tick = tick.wrapping_add(1);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The fail mode a route's policy ends up with.
pub fn effective_fail_mode(
    doc: &GatewayConfig,
    p: &ployrix_gateway_config::WafPolicy,
) -> WafFailMode {
    let default = doc.waf.as_ref().map(|w| w.fail_mode).unwrap_or_default();
    if p.fails_open(default) {
        WafFailMode::Open
    } else {
        WafFailMode::Closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(v: Value) -> GatewayConfig {
        serde_json::from_value(v).expect("doc")
    }

    fn base() -> Value {
        serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
            "upstreams": [
                {"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.5:80"}, {"address": "app.internal:8080"}]}
            ],
            "routes": [
                {"id": "shop", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
                 "action": {"type": "forward", "upstream": "app"},
                 "waf": {"mode": "block", "exclusions": [{"rule_id": 1}]}},
                {"id": "blog", "tenant": "t", "listeners": ["web"], "hosts": ["blog.test"],
                 "action": {"type": "forward", "upstream": "app"},
                 "waf": {"mode": "detect"}},
                {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
                 "action": {"type": "forward", "upstream": "app"}}
            ],
            "waf": {"address": "waf:9080", "health_port": 9081}
        })
    }

    fn control() -> WafControl {
        WafControl::new(WafOptions {
            socket: "/run/ployrix-waf/admin.sock".into(),
            log: None,
            bind: "0.0.0.0".parse().unwrap(),
            trusted_proxies: vec![("172.18.0.2".parse().unwrap(), 32)],
        })
        .unwrap()
    }

    #[test]
    fn protected_routes_become_sites_on_the_documents_ports() {
        let w = control();
        let (v, skipped, n) = w.render(&doc(base()), None).unwrap();
        assert_eq!(n, 2);
        let sites = &v["apps"]["http"]["servers"]["sites"];
        assert_eq!(sites["listen"][0], "0.0.0.0:9080");
        assert_eq!(
            v["apps"]["http"]["servers"]["health"]["listen"][0],
            "0.0.0.0:9081"
        );
        assert_eq!(sites["trusted_proxies"]["ranges"][0], "172.18.0.2/32");
        assert_eq!(
            v["admin"]["listen"], "unix//run/ployrix-waf/admin.sock|0660",
            "shared with this process through a group"
        );
        assert_eq!(v["logging"]["logs"]["default"]["writer"]["mode"], "0640");
        let routes = sites["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 3, "two sites and the 421 default");
        assert_eq!(
            routes[0]["match"][0]["header"]["X-Ployrix-Waf-Site"][0],
            "shop"
        );
        let dials = &routes[0]["handle"][1]["upstreams"];
        assert_eq!(dials[0]["dial"], "10.0.0.5:80");
        assert_eq!(dials[1]["dial"], "app.internal:8080");
        // Rule 1 is in no CRS: skipped and reported.
        assert_eq!(skipped["shop"], vec![1]);
        assert!(
            !v.to_string().contains("[\"plain\"]"),
            "the unprotected route is no site"
        );
    }

    #[test]
    fn the_union_keeps_sites_the_running_document_still_routes() {
        let w = control();
        let mut new = base();
        new["routes"][1].as_object_mut().unwrap().remove("waf");
        let (_, _, n) = w.render(&doc(new.clone()), None).unwrap();
        assert_eq!(n, 1);
        let (v, _, n) = w.render(&doc(new), Some(&doc(base()))).unwrap();
        assert_eq!(n, 2, "blog stays a site until the gateway stops sending it");
        assert!(v.to_string().contains("\"blog\""));
    }

    #[test]
    fn a_disabled_module_or_no_section_renders_no_sites() {
        let w = control();
        let mut d = base();
        d.as_object_mut().unwrap().remove("waf");
        let (v, _, n) = w.render(&doc(d), None).unwrap();
        assert_eq!(n, 0);
        assert_eq!(
            v["apps"]["http"]["servers"]["sites"]["listen"][0],
            "0.0.0.0:8080"
        );
        assert!(WafControl::off().render(&doc(base()), None).is_err());
    }

    #[test]
    fn a_custom_site_header_is_the_one_rendered() {
        let w = control();
        let mut d = base();
        d["waf"]["site_header"] = "X-Edge-Site".into();
        let (v, _, _) = w.render(&doc(d), None).unwrap();
        let t = v.to_string();
        assert!(
            t.contains("X-Edge-Site") && !t.contains("X-Ployrix-Waf-Site"),
            "{t}"
        );
        assert!(t.contains("REQUEST_HEADERS.x-edge-site"), "{t}");
    }

    #[test]
    fn events_are_bounded_newest_first_and_carry_no_matched_data() {
        let dir = std::env::temp_dir().join(format!(
            "ployrix-admin-waf-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("waf.log");
        let w = WafControl::new(WafOptions {
            log: Some(log.clone()),
            ..control().opts.unwrap()
        })
        .unwrap();
        let line = |tx: &str, site: &str| {
            let hit = r#"{"level":"error","ts":1796550293.48,"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. SQL Injection Attack Detected via libinjection [file \"/opt/coraza/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"] [line \"9974\"] [id \"942100\"] [rev \"\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&sos found within ARGS:id: 1' OR '1'='1 password=s3cret\"] [severity \"critical\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [tag \"attack-sqli\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=s3cret\"] [unique_id \"TX\"]"}"#;
            let report = r#"{"level":"warn","ts":1796550293.49,"logger":"http.handlers.waf","msg":"[client \"203.0.113.9\"] Coraza: Warning. ployrix-waf site=SITE method=POST score=8 [file \"\"] [line \"15181\"] [id \"9990\"] [rev \"\"] [msg \"ployrix-waf site=SITE method=POST score=8\"] [data \"\"] [severity \"unknown\"] [ver \"\"] [maturity \"0\"] [accuracy \"0\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=s3cret\"] [unique_id \"TX\"]"}"#;
            format!(
                "{}\n{}\n",
                hit.replace("TX", tx),
                report.replace("TX", tx).replace("SITE", site)
            )
        };
        let mut text = String::new();
        for i in 0..(MAX_EVENTS + 5) {
            text.push_str(&line(
                &format!("tx{i}"),
                if i % 2 == 0 { "shop" } else { "blog" },
            ));
        }
        std::fs::write(&log, text).unwrap();
        w.ingest();
        let all = w.events(usize::MAX, None);
        assert_eq!(all.len(), MAX_EVENTS, "bounded");
        assert_eq!(
            all[0].tx_id,
            format!("tx{}", MAX_EVENTS + 4),
            "newest first"
        );
        let shop = w.events(10, Some("shop"));
        assert_eq!(shop.len(), 10);
        assert!(shop.iter().all(|e| e.site == "shop"));
        let json = serde_json::to_string(&all).unwrap();
        for leaked in ["s3cret", "' OR", "Matched", "password", "?"] {
            assert!(!json.contains(leaked), "{leaked} in {json}");
        }
        assert_eq!(all[0].path, "/login");
        // Appended lines are read once; a rolled (shorter) file from the start.
        std::fs::write(&log, line("fresh", "shop")).unwrap();
        w.ingest();
        assert_eq!(w.events(1, None)[0].tx_id, "fresh");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_never_a_link_or_a_fifo() {
        let dir = std::env::temp_dir().join(format!(
            "ployrix-admin-waflink-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("panel-file");
        std::fs::write(&secret, "{}\n").unwrap();
        let control = |log: &Path| {
            WafControl::new(WafOptions {
                log: Some(log.to_owned()),
                ..control().opts.unwrap()
            })
            .unwrap()
        };

        // A symbolic link to a file the panel can read.
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let w = control(&link);
        w.ingest();
        let e = w.status().log_error.expect("refused");
        assert!(e.contains("symbolic link"), "{e}");

        // A hard link to it.
        let hard = dir.join("hard.log");
        std::fs::hard_link(&secret, &hard).unwrap();
        let w = control(&hard);
        w.ingest();
        assert!(
            w.status()
                .log_error
                .expect("refused")
                .contains("more than one link")
        );

        // A FIFO with no writer: refused at once instead of blocking forever.
        let fifo = dir.join("fifo.log");
        let ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success();
        assert!(ok, "mkfifo");
        let w = Arc::new(control(&fifo));
        let started = std::time::Instant::now();
        let (tx, rx) = std::sync::mpsc::channel();
        let r = w.clone();
        std::thread::spawn(move || {
            r.ingest();
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("ingest returned instead of blocking on the FIFO");
        assert!(started.elapsed() < Duration::from_secs(5));
        let e = w.status().log_error.expect("refused");
        assert!(e.contains("not a regular file"), "{e}");

        // A regular file is read.
        let log = dir.join("waf.log");
        std::fs::write(&log, "not a coraza line\n").unwrap();
        let w = control(&log);
        w.ingest();
        assert_eq!(w.status().log_error, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A listener that answers like the WAF's health server while `up` is
    /// set, and closes connections otherwise.
    async fn health_stub(up: Arc<AtomicBool>) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let up = up.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    if up {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn the_health_probe_tells_a_running_waf_from_a_down_one() {
        let up = Arc::new(AtomicBool::new(true));
        let addr = health_stub(up.clone()).await;
        let endpoint = |port: u16| ployrix_gateway_config::WafEndpoint {
            address: TargetAddress::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 9))),
            health_port: port,
            fail_mode: WafFailMode::Closed,
            site_header: render::SITE_HEADER.into(),
            check_interval_ms: 5_000,
        };
        assert!(health_answers(&endpoint(addr.port())).await);
        up.store(false, Ordering::SeqCst);
        assert!(!health_answers(&endpoint(addr.port())).await);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(!health_answers(&endpoint(port)).await);
    }

    /// The boot configuration of deploy/waf (the WAF under its own uid)
    /// opens the socket and the log to the shared group exactly as every
    /// load does, so a load never changes them.
    #[test]
    fn the_deploy_boot_configuration_matches_what_is_loaded() {
        let boot: Value =
            serde_json::from_str(include_str!("../../../deploy/waf/boot.json")).unwrap();
        let (loaded, _, _) = control().render(&doc(base()), None).unwrap();
        assert_eq!(boot["admin"], loaded["admin"]);
        assert_eq!(boot["logging"], loaded["logging"]);
    }
}
