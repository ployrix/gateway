//! Admin API: health, readiness, metrics, status and configuration.
//!
//! Binds to loopback by default. Reading status or configuration and
//! applying a configuration need `Authorization: Bearer <token>`; without a
//! configured token those endpoints answer 403. Health, readiness and
//! metrics are open (they expose no tenant data beyond route ids).

use crate::client::{Body, full};
use crate::control::{ApplyError, Gateway};
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ployrix_gateway_config::shared_usage as usage;
use ployrix_gateway_config::{GatewayConfig, ModuleId};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const MAX_CONFIG_BYTES: usize = 64 * 1024 * 1024;

/// A bearer token compared in constant time.
#[derive(Clone)]
pub struct AdminToken(Arc<[u8]>);

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminToken(..)")
    }
}

impl AdminToken {
    /// Tokens shorter than 32 bytes are refused.
    pub fn new(token: &str) -> Result<Self, String> {
        let t = token.trim();
        if t.len() < 32 {
            return Err("the admin token must be at least 32 characters".into());
        }
        Ok(Self(t.as_bytes().into()))
    }

    fn matches(&self, header: Option<&HeaderValue>) -> bool {
        let Some(given) = header
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return false;
        };
        let (a, b) = (given.as_bytes(), &*self.0);
        let mut diff = a.len() ^ b.len();
        for (i, expected) in b.iter().enumerate() {
            diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ expected);
        }
        diff == 0
    }
}

/// How an admin connection reached the gateway. `/content` writes files
/// that nodes serve (and, with `--content-php`, run), so it answers only
/// over mutual TLS, the Unix admin socket or loopback: a plain TCP admin
/// listener on another address carries the token in clear and is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    /// The TCP listener with `--admin-tls-*` (client certificate checked).
    MutualTls,
    /// `--admin-socket`.
    UnixSocket,
    /// The plain TCP listener, with the peer's address.
    Tcp(IpAddr),
}

impl Channel {
    /// Whether `/content` may be used over this connection.
    pub(crate) fn may_write_content(self) -> bool {
        match self {
            Self::MutualTls | Self::UnixSocket => true,
            Self::Tcp(IpAddr::V4(ip)) => ip.is_loopback(),
            Self::Tcp(IpAddr::V6(ip)) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        }
    }
}

/// Connections an admin listener serves at once. Whoever can reach it can
/// open them without a token, and each holds a file descriptor that the
/// sites need as well. One over it is closed.
const MAX_CONNECTIONS: usize = 512;
/// Of those one other machine (an IPv4 address, an IPv6 /64) has at most
/// this many, so that it cannot keep the others out.
const MAX_PER_ADDRESS: u32 = 64;

/// How long an admin connection may go without a request in flight, the
/// time its client takes for the end of an answer included.
const IDLE: Duration = Duration::from_secs(60);

/// The places of one admin listener.
pub(crate) struct Places {
    all: Arc<crate::overload::Gate>,
    each: Arc<crate::limits::ClientCounter>,
    per_address: u32,
    /// When it was last said that there was none left.
    told: std::sync::Mutex<Option<std::time::Instant>>,
}

/// A connection's place, for as long as it is open.
pub(crate) struct Place {
    _of_all: crate::overload::Permit,
    _of_its_own: Option<crate::limits::Slot>,
}

impl Places {
    pub(crate) fn new() -> Self {
        Self::of(MAX_CONNECTIONS, MAX_PER_ADDRESS)
    }

    fn of(all: usize, per_address: u32) -> Self {
        Self {
            all: crate::overload::Gate::new(all, 0, Duration::ZERO),
            each: Arc::default(),
            per_address,
            told: std::sync::Mutex::new(None),
        }
    }

    /// A place for `peer` (`None`: over the socket), if there is one.
    pub(crate) fn take(&self, peer: Option<IpAddr>) -> Option<Place> {
        // Everything on this machine has the same address.
        let peer = peer.map(|ip| ip.to_canonical());
        let limit = match peer {
            Some(ip) if !ip.is_loopback() => self.per_address,
            _ => 0,
        };
        let own = self
            .each
            .acquire(peer.unwrap_or(IpAddr::from([127, 0, 0, 1])), limit);
        let place = own.ok().and_then(|own| {
            Some(Place {
                _of_all: self.all.try_enter()?,
                _of_its_own: own,
            })
        });
        if place.is_none() {
            self.tell(peer);
        }
        place
    }

    fn tell(&self, peer: Option<IpAddr>) {
        let mut told = self
            .told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if told.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
            *told = Some(std::time::Instant::now());
            tracing::warn!(
                peer = ?peer,
                "admin API: too many connections, new ones are closed (said once a minute)"
            );
        }
    }
}

pub async fn serve(listener: TcpListener, gateway: Arc<Gateway>, token: Option<AdminToken>) {
    serve_within(Places::new(), listener, gateway, token).await;
}

async fn serve_within(
    places: Places,
    listener: TcpListener,
    gateway: Arc<Gateway>,
    token: Option<AdminToken>,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Some(place) = places.take(Some(peer.ip())) else {
            continue;
        };
        tokio::spawn(connection(
            stream,
            gateway.clone(),
            token.clone(),
            Channel::Tcp(peer.ip()),
            place,
        ));
    }
}

/// The admin API on a Unix socket (`--admin-socket`): reachable only by
/// accounts the socket's file permissions let in, with no TCP port at all.
/// The bearer token is still required.
#[cfg(unix)]
pub async fn serve_unix(
    listener: tokio::net::UnixListener,
    gateway: Arc<Gateway>,
    token: Option<AdminToken>,
) {
    let places = Places::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Some(place) = places.take(None) else {
            continue;
        };
        tokio::spawn(connection(
            stream,
            gateway.clone(),
            token.clone(),
            Channel::UnixSocket,
            place,
        ));
    }
}

/// Binds the admin socket at `path` with mode 0660 (owner and group).
/// A stale socket left by a previous run is replaced; any other file at
/// the path is refused rather than removed.
#[cfg(unix)]
pub fn bind_unix(path: &std::path::Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub(crate) async fn connection<S>(
    stream: S,
    gateway: Arc<Gateway>,
    token: Option<AdminToken>,
    channel: Channel,
    _place: Place,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(watch) = crate::conn_watch::ConnWatch::new(IDLE, IDLE, 0) else {
        return;
    };
    let watched = watch.clone();
    let svc = service_fn(move |req| {
        let busy = watched.request();
        let answer = route(req, gateway.clone(), token.clone(), channel);
        async move {
            let answer = answer.await?;
            Ok::<_, Infallible>(
                answer.map(|body| crate::conn_watch::ConnBody::new(body, Some(busy), None)),
            )
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), svc);
    tokio::select! {
        _ = conn => {}
        why = watch.expired() => tracing::debug!(reason = ?why, "admin connection closed"),
    }
}

/// The only admin paths answered without the bearer token (probes and
/// the metrics scrape). Every other path, known or not, asks for it.
pub const OPEN_PATHS: [&str; 3] = ["/healthz", "/readyz", "/metrics"];

async fn route(
    req: Request<Incoming>,
    gw: Arc<Gateway>,
    token: Option<AdminToken>,
    channel: Channel,
) -> Result<Response<Body>, Infallible> {
    let authorized = token
        .as_ref()
        .is_some_and(|t| t.matches(req.headers().get(header::AUTHORIZATION)));
    let path = req.uri().path().to_owned();
    // Everything needs the token except the paths of [`OPEN_PATHS`]: a
    // route added below is protected without being named anywhere else.
    let protected = !OPEN_PATHS.contains(&path.as_str());
    let resp = match (req.method(), path.as_str()) {
        (&Method::GET, "/healthz") => text(StatusCode::OK, "ok\n"),
        (&Method::GET, "/readyz") => {
            if gw.snapshot().generation > 0 {
                text(StatusCode::OK, "ready\n")
            } else {
                text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no configuration applied\n",
                )
            }
        }
        (&Method::GET, "/metrics") if !gw.module_enabled(ModuleId::Observability) => {
            module_disabled(ModuleId::Observability)
        }
        (&Method::GET, "/metrics") => {
            let mut r = text(StatusCode::OK, gw.metrics().encode());
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                ),
            );
            r
        }
        _ if protected && token.is_none() => json(
            StatusCode::FORBIDDEN,
            &error_body("the admin token is not configured"),
        ),
        _ if protected && !authorized => {
            let mut r = json(
                StatusCode::UNAUTHORIZED,
                &error_body("missing or wrong bearer token"),
            );
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            r
        }
        (&Method::GET, "/status") => json(StatusCode::OK, &gw.status().await),
        (&Method::GET, "/blocklist") => json(
            StatusCode::OK,
            &serde_json::json!({"sources": gw.blocklist()}),
        ),
        (&Method::GET, "/config") => json(StatusCode::OK, &*gw.snapshot().config),
        (&Method::PUT, "/config") => match gw.config_owner() {
            Some(owner) => json(StatusCode::CONFLICT, &error_body(owner)),
            None => put_config(req, &gw).await,
        },
        (&Method::POST, usage::PATH) if !gw.module_enabled(ModuleId::Cluster) => {
            module_disabled(ModuleId::Cluster)
        }
        (&Method::POST, usage::PATH) => shared_usage(req, gw).await,
        (&Method::GET, "/providers") => json(StatusCode::OK, &gw.provider_reports()),
        (&Method::POST, "/explain") => explain(req, &gw).await,
        #[cfg(feature = "hosting")]
        (&Method::POST, "/folder") => folder(req).await,
        #[cfg(feature = "hosting")]
        (_, "/folder") => text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n"),
        (&Method::POST, "/requests") => requests(req, &gw).await,
        (&Method::GET, "/modules") => json(StatusCode::OK, &gw.modules().await),
        (_, "/cache/purge" | "/cache/stats" | "/cache/paths")
            if !gw.module_enabled(ModuleId::HttpCache) =>
        {
            module_disabled(ModuleId::HttpCache)
        }
        (
            &Method::GET,
            "/api-gateway/consumers"
            | "/api-gateway/jwt-providers"
            | "/api-gateway/providers"
            | "/api-gateway/analytics"
            | "/api-gateway/quotas",
        ) if !gw.module_enabled(ModuleId::ApiGateway) || !cfg!(feature = "api-gateway") => {
            module_disabled(ModuleId::ApiGateway)
        }
        #[cfg(feature = "api-gateway")]
        (&Method::GET, "/api-gateway/consumers") => json(StatusCode::OK, &gw.api_consumers()),
        #[cfg(feature = "api-gateway")]
        (&Method::GET, "/api-gateway/jwt-providers") => json(
            StatusCode::OK,
            &serde_json::json!({"providers": gw.jwt_providers()}),
        ),
        #[cfg(feature = "api-gateway")]
        (&Method::GET, "/api-gateway/providers") => {
            let mut v = gw.api_shared().statuses();
            v["jwt_providers"] = serde_json::to_value(gw.jwt_providers()).unwrap_or_default();
            json(StatusCode::OK, &v)
        }
        #[cfg(feature = "api-gateway")]
        (&Method::GET, "/api-gateway/analytics") => api_analytics(req.uri().query(), &gw),
        #[cfg(feature = "api-gateway")]
        (&Method::GET, "/api-gateway/quotas") => api_quotas(req.uri().query(), &gw),
        (_, p)
            if p.starts_with("/ai-gateway/")
                && (!gw.module_enabled(ModuleId::AiGateway) || !cfg!(feature = "ai-gateway")) =>
        {
            module_disabled(ModuleId::AiGateway)
        }
        #[cfg(feature = "ai-gateway")]
        (&Method::GET, "/ai-gateway/providers") => json(StatusCode::OK, &gw.ai_shared().statuses()),
        #[cfg(feature = "ai-gateway")]
        (&Method::GET, "/ai-gateway/usage") => ai_usage(req.uri().query(), &gw),
        #[cfg(feature = "ai-gateway")]
        (&Method::GET, "/ai-gateway/budgets") => {
            let p = match api_params(req.uri().query(), &["consumer"]) {
                Ok(p) => p,
                Err(r) => return Ok(r),
            };
            json(
                StatusCode::OK,
                &gw.ai_shared()
                    .budget_report(p.get("consumer").map(String::as_str)),
            )
        }
        #[cfg(feature = "ai-gateway")]
        (&Method::POST, p) if p.starts_with("/ai-gateway/providers/") && p.ends_with("/test") => {
            let id = &p["/ai-gateway/providers/".len()..p.len() - "/test".len()];
            ai_test(id, &gw).await
        }
        (_, p) if p.starts_with("/ai-gateway/") => {
            let known = matches!(
                p,
                "/ai-gateway/providers" | "/ai-gateway/usage" | "/ai-gateway/budgets"
            ) || (p.starts_with("/ai-gateway/providers/") && p.ends_with("/test"));
            if known {
                text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n")
            } else {
                text(StatusCode::NOT_FOUND, "not found\n")
            }
        }
        (_, p)
            if (p == "/content" || p.starts_with("/content/")) && !channel.may_write_content() =>
        {
            json(
                StatusCode::FORBIDDEN,
                &error_body(
                    "/content answers only over mutual TLS (--admin-tls-*), the admin socket or loopback",
                ),
            )
        }
        (_, p) if p == "/content" || p.starts_with("/content/") => {
            let (status, body) = crate::content::handle(req, &gw).await;
            json(status, &body)
        }
        (&Method::POST, "/cache/purge") => purge(req, &gw).await,
        (&Method::GET, "/cache/stats") => cache_stats(req.uri().query(), &gw),
        (&Method::GET, "/cache/paths") => cache_paths(req.uri().query(), gw.clone()).await,
        (&Method::GET, p) if p.starts_with("/upstreams/") => {
            let id = &p["/upstreams/".len()..];
            match gw.upstream_status(id) {
                Some(u) => json(StatusCode::OK, &u),
                None => json(StatusCode::NOT_FOUND, &error_body("no such upstream")),
            }
        }
        (_, p) if p.starts_with("/upstreams/") => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n")
        }
        #[cfg(feature = "acme")]
        (&Method::POST, "/acme/import") => import_acme(req, &gw).await,
        (&Method::GET, "/certificates") => json(StatusCode::OK, &gw.certificate_inventory().await),
        #[cfg(feature = "acme")]
        (&Method::POST, "/certificates/import") => import_certificate(req, &gw).await,
        #[cfg(feature = "acme")]
        (&Method::POST, "/certificates/prune") => prune_certificates(req, &gw).await,
        #[cfg(feature = "acme")]
        (&Method::POST, p) if p.starts_with("/acme/renew/") => {
            match gw.acme_renew_now(&p["/acme/renew/".len()..]) {
                Ok(()) => json(
                    StatusCode::ACCEPTED,
                    &serde_json::json!({"queued": &p["/acme/renew/".len()..]}),
                ),
                Err(e) => json(StatusCode::NOT_FOUND, &error_body(&e)),
            }
        }
        #[cfg(feature = "acme")]
        (&Method::GET, p)
            if p.starts_with("/acme/certificates/") && !gw.module_enabled(ModuleId::Cluster) =>
        {
            module_disabled(ModuleId::Cluster)
        }
        #[cfg(feature = "acme")]
        (&Method::GET, p) if p.starts_with("/acme/certificates/") => {
            match gw.acme_certificate(&p["/acme/certificates/".len()..]) {
                Some(c) => {
                    let mut r = json(StatusCode::OK, &c);
                    // Holds a private key.
                    r.headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    r
                }
                None => json(
                    StatusCode::NOT_FOUND,
                    &error_body("no issued certificate with this name"),
                ),
            }
        }
        (
            _,
            "/healthz"
            | "/readyz"
            | "/metrics"
            | "/status"
            | "/config"
            | "/cache/purge"
            | "/cache/stats"
            | "/cache/paths"
            | "/providers"
            | usage::PATH
            | "/explain"
            | "/requests"
            | "/modules"
            | "/api-gateway/consumers"
            | "/api-gateway/jwt-providers"
            | "/api-gateway/providers"
            | "/api-gateway/analytics"
            | "/api-gateway/quotas"
            | "/certificates",
        ) => text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n"),
        _ => text(StatusCode::NOT_FOUND, "not found\n"),
    };
    Ok(resp)
}

/// `POST /shared-usage`: the panel tells what the other gateways it manages
/// counted for rate limits and quotas, and is told what this one did (ADR
/// G0020).
async fn shared_usage(req: Request<Incoming>, gw: Arc<Gateway>) -> Response<Body> {
    let bytes = match Limited::new(req.into_body(), usage::MAX_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("message too large or unreadable"),
            );
        }
    };
    let done = tokio::task::spawn_blocking(move || {
        let ask: usage::Ask = serde_json::from_slice(&bytes)
            .map_err(|e| format!("line {}, column {}", e.line(), e.column()))?;
        if ask.panel.is_empty() || ask.panel.len() > 64 {
            return Err("panel: 1 to 64 characters".to_owned());
        }
        Ok(gw.exchange_usage(&ask))
    })
    .await;
    match done {
        Ok(Ok(answer)) => json(StatusCode::OK, &answer),
        Ok(Err(e)) => json(
            StatusCode::BAD_REQUEST,
            &error_body(&format!("not a usage message ({e})")),
        ),
        Err(_) => json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &error_body("the counts could not be exchanged"),
        ),
    }
}

/// Header naming the generation (`GET /status`) the caller based its
/// document on; another running generation is answered 409.
pub const EXPECTED_GENERATION: &str = "x-expected-generation";
/// Header with the management controller's monotonic sequence of the
/// pushed document; an older sequence than the running one is answered 409.
pub const CONFIG_SEQUENCE: &str = "x-config-sequence";
/// Header with `sha256:<hex>` of the body; a body that does not match is
/// answered 400 and not applied.
pub const CONFIG_DIGEST: &str = "x-config-digest";

/// `sha256:<hex>` of `bytes`.
pub fn config_digest(bytes: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn number_header(req: &Request<Incoming>, name: &str) -> Result<Option<u64>, String> {
    match req.headers().get(name) {
        None => Ok(None),
        Some(v) => v
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Some)
            .ok_or_else(|| format!("{name} must be a whole number")),
    }
}

async fn put_config(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    let (expected, sequence) = match (
        number_header(&req, EXPECTED_GENERATION),
        number_header(&req, CONFIG_SEQUENCE),
    ) {
        (Ok(e), Ok(s)) => (e, s),
        (Err(m), _) | (_, Err(m)) => return json(StatusCode::BAD_REQUEST, &error_body(&m)),
    };
    let claimed = req
        .headers()
        .get(CONFIG_DIGEST)
        .map(|v| v.to_str().unwrap_or("").trim().to_ascii_lowercase());
    let bytes = match Limited::new(req.into_body(), MAX_CONFIG_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("configuration too large or unreadable"),
            );
        }
    };
    let digest = config_digest(&bytes);
    if let Some(claimed) = claimed
        && claimed != digest
    {
        return json(
            StatusCode::BAD_REQUEST,
            &error_body("the body does not match X-Config-Digest; nothing was applied"),
        );
    }
    let cfg: GatewayConfig = match serde_json::from_slice(&bytes) {
        Ok(c) => c,
        Err(e) => {
            return json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &serde_json::json!({"error": "invalid configuration", "errors": [{"path": "", "message": e.to_string()}]}),
            );
        }
    };
    let pushed = crate::control::Pushed {
        sequence,
        digest: Some(digest),
    };
    match gw.apply_versioned(cfg, expected, Some(pushed)).await {
        Ok(applied) => json(StatusCode::OK, &applied),
        Err(
            e @ (ApplyError::Stale { .. }
            | ApplyError::StaleSequence { .. }
            | ApplyError::ConflictingSequence { .. }),
        ) => json(StatusCode::CONFLICT, &error_body(&e.to_string())),
        Err(e @ ApplyError::Busy(_)) => {
            json(StatusCode::SERVICE_UNAVAILABLE, &error_body(&e.to_string()))
        }
        Err(e) => json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &serde_json::json!({"error": "configuration rejected; the previous configuration stays live", "errors": e.details()}),
        ),
    }
}

/// Largest question about a request, or a folder.
const MAX_QUESTION_BYTES: usize = 64 * 1024;

/// The question in a request's body, or what to answer where there is none.
async fn question<T: serde::de::DeserializeOwned>(
    req: Request<Incoming>,
) -> Result<T, Response<Body>> {
    let body = Limited::new(req.into_body(), MAX_QUESTION_BYTES);
    let bytes = body.collect().await.map_err(|_| {
        json(
            StatusCode::PAYLOAD_TOO_LARGE,
            &error_body("question too large or unreadable"),
        )
    })?;
    serde_json::from_slice(&bytes.to_bytes())
        .map_err(|e| json(StatusCode::BAD_REQUEST, &error_body(&e.to_string())))
}

/// `POST /explain`: the route each listener of the running configuration
/// gives a request ([`crate::explain`]). Read-only.
async fn explain(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    let q: crate::explain::Question = match question(req).await {
        Ok(q) => q,
        Err(answer) => return answer,
    };
    match crate::explain::explain(&gw.snapshot(), &q) {
        Ok(v) => json(StatusCode::OK, &v),
        Err(e) => json(StatusCode::BAD_REQUEST, &error_body(&e)),
    }
}

/// `POST /folder`: whether a site can be served from a folder of this
/// machine ([`crate::folders::look`]). Read-only.
#[cfg(feature = "hosting")]
async fn folder(req: Request<Incoming>) -> Response<Body> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Question {
        path: std::path::PathBuf,
    }
    match question::<Question>(req).await {
        Ok(q) if !q.path.is_absolute() => json(
            StatusCode::BAD_REQUEST,
            &error_body("path: write the folder's whole path"),
        ),
        Ok(q) => json(StatusCode::OK, &crate::folders::look(&q.path).await),
        Err(answer) => answer,
    }
}

/// `POST /requests`: the requests answered since the last question
/// ([`crate::recent`]). Asking is what makes the gateway keep them.
async fn requests(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    let q: crate::recent::Question = match question(req).await {
        Ok(q) => q,
        Err(answer) => return answer,
    };
    match gw.recent().look(&q) {
        Ok(a) => json(StatusCode::OK, &a),
        Err(e @ crate::recent::LookError::Question(_)) => {
            json(StatusCode::BAD_REQUEST, &error_body(&e.to_string()))
        }
        Err(e @ crate::recent::LookError::Full) => {
            json(StatusCode::TOO_MANY_REQUESTS, &error_body(&e.to_string()))
        }
    }
}

/// A request body that holds a private key, wiped when dropped. (The
/// buffers the connection read it through are the HTTP library's.)
#[cfg(feature = "acme")]
struct SecretBody(bytes::BytesMut);

#[cfg(feature = "acme")]
impl SecretBody {
    fn of(body: bytes::Bytes) -> Self {
        // In place when nothing else holds the bytes; a copy otherwise.
        Self(
            body.try_into_mut()
                .unwrap_or_else(|shared| bytes::BytesMut::from(&shared[..])),
        )
    }
}

#[cfg(feature = "acme")]
impl AsRef<[u8]> for SecretBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(feature = "acme")]
impl Drop for SecretBody {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0[..]);
    }
}

/// `POST /acme/import`: the body is Traefik's `acme.json`. Answers the
/// import report; the body is never echoed (it holds private keys).
#[cfg(feature = "acme")]
async fn import_acme(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    let bytes = match Limited::new(req.into_body(), MAX_CONFIG_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("store too large or unreadable"),
            );
        }
    };
    let body = SecretBody::of(bytes);
    let mut r = match gw.import_acme(body).await {
        Ok(report) => json(StatusCode::OK, &report),
        Err(e) => json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(&e)),
    };
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /certificates/import`: `{"name", "cert_pem", "key_pem"}`. Stores
/// a checked pair under the state directory and answers where; the
/// document is not changed. Errors never quote the key.
#[cfg(feature = "acme")]
async fn import_certificate(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    let limit = 2 * crate::cert_store::MAX_IMPORT_PEM + 1024;
    let bytes = match Limited::new(req.into_body(), limit).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("certificate and key are at most 64 KiB each"),
            );
        }
    };
    let body = SecretBody::of(bytes);
    let parsed: Result<crate::cert_store::ImportRequest, _> = serde_json::from_slice(&body.0);
    drop(body);
    let mut r = match parsed {
        Err(e) => json(
            StatusCode::BAD_REQUEST,
            &error_body(&format!(
                "expected {{\"name\", \"cert_pem\", \"key_pem\"}} (line {}, column {})",
                e.line(),
                e.column()
            )),
        ),
        Ok(req) => match gw.import_certificate(req).await {
            Ok(done) => json(StatusCode::OK, &done),
            Err(e) => json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(&e)),
        },
    };
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /certificates/prune`: `{"keep": [paths], "older_than_seconds",
/// "only"?}`. Removes imported pairs that neither `keep` nor the running
/// configuration names and that are older than the cutoff (or just the
/// import folder `only`); answers counts, never file contents.
#[cfg(feature = "acme")]
async fn prune_certificates(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Prune {
        #[serde(default)]
        keep: Vec<std::path::PathBuf>,
        older_than_seconds: u64,
        #[serde(default)]
        only: Option<std::path::PathBuf>,
    }
    let bytes = match Limited::new(req.into_body(), 1024 * 1024).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("the request is larger than 1 MiB"),
            );
        }
    };
    match serde_json::from_slice::<Prune>(&bytes) {
        Err(e) => json(
            StatusCode::BAD_REQUEST,
            &error_body(&format!(
                "expected {{\"keep\", \"older_than_seconds\", \"only\"?}} (line {}, column {})",
                e.line(),
                e.column()
            )),
        ),
        Ok(p) => match gw
            .prune_certificates(
                p.keep,
                std::time::Duration::from_secs(p.older_than_seconds),
                p.only,
            )
            .await
        {
            Ok(done) => json(StatusCode::OK, &done),
            Err(e) => json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(&e)),
        },
    }
}

/// `POST /cache/purge`: `{"tenant": "...", "host"?, "path_prefix"?,
/// "urls"?, "tags"?, "soft"?}`. Answers `{"purged": n}`, with `"soft": true` when the pages were marked stale instead of removed.
async fn purge(req: Request<Incoming>, gw: &Gateway) -> Response<Body> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[cfg_attr(not(feature = "cache"), allow(dead_code))]
    struct Purge {
        tenant: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        path_prefix: Option<String>,
        #[serde(default)]
        urls: Vec<String>,
        #[serde(default)]
        tags: Vec<String>,
        /// Mark the pages of `urls` or `tags` stale instead of removing
        /// them (anything else is removed).
        #[serde(default)]
        soft: bool,
    }
    let bytes = match Limited::new(req.into_body(), 64 * 1024).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return json(
                StatusCode::PAYLOAD_TOO_LARGE,
                &error_body("request too large or unreadable"),
            );
        }
    };
    let p: Purge = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => {
            return json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error_body(&format!("invalid purge request: {e}")),
            );
        }
    };
    if p.tenant.is_empty() || p.tags.len() > 256 {
        return json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &error_body("tenant is required; at most 256 tags"),
        );
    }
    if p.path_prefix
        .as_deref()
        .is_some_and(|x| !x.starts_with('/'))
    {
        return json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &error_body("path_prefix must start with '/'"),
        );
    }
    if p.urls.len() > 256
        || p.urls.iter().any(|u| {
            !u.starts_with('/') || u.len() > 2_048 || u.bytes().any(|b| !b.is_ascii_graphic())
        })
    {
        return json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &error_body(
                "urls: at most 256, each a path starting with '/' (with an optional query) of at most 2048 visible characters",
            ),
        );
    }
    if !p.urls.is_empty() && p.host.as_deref().is_none_or(str::is_empty) {
        return json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &error_body("urls need a host"),
        );
    }
    #[cfg(feature = "cache")]
    {
        let filter = crate::cache::PurgeFilter::new(
            p.host.as_deref(),
            p.path_prefix.as_deref(),
            &p.urls,
            &p.tags,
        );
        // Only URL and tag purges can be soft; the others remove.
        let soft = p.soft && !(p.urls.is_empty() && p.tags.is_empty());
        let n = if soft {
            gw.purge_cache_soft(&p.tenant, &filter)
        } else {
            gw.purge_cache(&p.tenant, &filter)
        };
        gw.metrics().cache_purge("admin");
        tracing::info!(tenant = %p.tenant, purged = n, soft, "cache purged");
        let body = if soft {
            serde_json::json!({ "purged": n, "soft": true })
        } else {
            serde_json::json!({ "purged": n })
        };
        json(StatusCode::OK, &body)
    }
    #[cfg(not(feature = "cache"))]
    {
        let _ = (gw, p);
        json(
            StatusCode::NOT_IMPLEMENTED,
            &error_body("this gateway was built without the cache"),
        )
    }
}

/// `GET /cache/stats?tenant=..&host=..`: the cache's results per
/// (tenant, host), optionally of one tenant and/or host.
/// The query's parameters, each once and known: `Err` answers 422.
#[cfg(feature = "api-gateway")]
fn api_params<'a>(
    query: Option<&str>,
    known: &[&'a str],
) -> Result<std::collections::HashMap<&'a str, String>, Response<Body>> {
    let mut out = std::collections::HashMap::new();
    let bad = |m: String| json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(&m));
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let Some(name) = known.iter().find(|n| **n == k) else {
            return Err(bad(format!("known parameters: {}", known.join(", "))));
        };
        let v = crate::api_gateway::oidc::form_decode(v)
            .filter(|v| !v.is_empty() && v.len() <= 512 && !v.chars().any(char::is_control))
            .ok_or_else(|| bad(format!("{name}: 1 to 512 characters")))?;
        if out.insert(*name, v).is_some() {
            return Err(bad(format!("{name} given twice")));
        }
    }
    Ok(out)
}

/// `GET /api-gateway/analytics?window=1h|24h&route=&consumer=&limit=`.
#[cfg(feature = "api-gateway")]
fn api_analytics(query: Option<&str>, gw: &Gateway) -> Response<Body> {
    use crate::api_gateway::analytics::{MAX_ROWS, Query, Window};
    let mut p = match api_params(query, &["window", "route", "consumer", "limit"]) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let window = match p.remove("window").as_deref().map(Window::parse) {
        None => Window::Hour,
        Some(Some(w)) => w,
        Some(None) => {
            return json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error_body("window: 1h or 24h"),
            );
        }
    };
    let limit = match p.remove("limit").map(|l| l.parse::<usize>()) {
        None => 50,
        Some(Ok(n)) if (1..=MAX_ROWS).contains(&n) => n,
        Some(_) => {
            return json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error_body(&format!("limit: 1 to {MAX_ROWS}")),
            );
        }
    };
    let q = Query {
        window,
        route: p.remove("route"),
        consumer: p.remove("consumer"),
        limit,
    };
    json(StatusCode::OK, &gw.api_shared().analytics.query(&q))
}

/// `GET /ai-gateway/usage?window=24h|7d|30d|total&group_by=model|provider|upstream_model|consumer|key|tenant&tenant=&consumer=&limit=`.
#[cfg(feature = "ai-gateway")]
fn ai_usage(query: Option<&str>, gw: &Gateway) -> Response<Body> {
    use crate::ai_gateway::usage::{GroupBy, MAX_ROWS, Query, Window};
    let mut p = match api_params(
        query,
        &["window", "group_by", "tenant", "consumer", "limit"],
    ) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let bad = |m: &str| json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(m));
    let window = match p.remove("window").as_deref().map(Window::parse) {
        None => Window::Day,
        Some(Some(w)) => w,
        Some(None) => return bad("window: 24h, 7d, 30d or total"),
    };
    let group_by = match p.remove("group_by").as_deref().map(GroupBy::parse) {
        None => GroupBy::Model,
        Some(Some(g)) => g,
        Some(None) => {
            return bad("group_by: model, provider, upstream_model, consumer, key or tenant");
        }
    };
    let limit = match p.remove("limit").map(|l| l.parse::<usize>()) {
        None => 50,
        Some(Ok(n)) if (1..=MAX_ROWS).contains(&n) => n,
        Some(_) => return bad(&format!("limit: 1 to {MAX_ROWS}")),
    };
    let q = Query {
        window,
        group_by,
        tenant: p.remove("tenant"),
        consumer: p.remove("consumer"),
        limit,
    };
    match gw.ai_shared().runtime() {
        Some(rt) => json(StatusCode::OK, &rt.usage_report(&q)),
        None => json(
            StatusCode::OK,
            &gw.ai_shared()
                .usage
                .query(&q, "USD", crate::api_gateway::now_unix()),
        ),
    }
}

/// `POST /ai-gateway/providers/{id}/test`: lists the provider's models
/// (a free call for every supported kind; nothing billable is sent).
#[cfg(feature = "ai-gateway")]
async fn ai_test(id: &str, gw: &Gateway) -> Response<Body> {
    let Some(p) = gw.ai_shared().runtime().and_then(|r| r.provider(id)) else {
        return json(StatusCode::NOT_FOUND, &error_body("no such AI provider"));
    };
    let started = std::time::Instant::now();
    let result = p.list_models(4 * 1024 * 1024).await;
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let body = match result {
        Ok(models) => {
            p.succeeded();
            serde_json::json!({
                "id": id, "ok": true, "billable": false, "latency_ms": ms,
                "method": "GET /models", "models": models,
            })
        }
        Err(e) => {
            p.failed(&e);
            serde_json::json!({
                "id": id, "ok": false, "billable": false, "latency_ms": ms,
                "method": "GET /models", "error": e,
            })
        }
    };
    json(StatusCode::OK, &body)
}

/// `GET /api-gateway/quotas[?consumer=]`.
#[cfg(feature = "api-gateway")]
fn api_quotas(query: Option<&str>, gw: &Gateway) -> Response<Body> {
    let p = match api_params(query, &["consumer"]) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let cfg = gw.snapshot().config.clone();
    json(
        StatusCode::OK,
        &gw.api_shared()
            .quota_report(&cfg, p.get("consumer").map(String::as_str)),
    )
}

fn cache_stats(query: Option<&str>, gw: &Gateway) -> Response<Body> {
    let mut tenant = None;
    let mut host = None;
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let slot = match k {
            "tenant" => &mut tenant,
            "host" => &mut host,
            _ => {
                return json(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &error_body("only the parameters tenant and host are known"),
                );
            }
        };
        let v = crate::login_guard::normalize(v);
        if v.is_empty() || v.len() > 253 || slot.replace(v).is_some() {
            return json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error_body("tenant and host: once each, 1 to 253 characters"),
            );
        }
    }
    #[cfg(feature = "cache")]
    {
        let hosts = gw.cache_stats(tenant.as_deref(), host.as_deref());
        json(StatusCode::OK, &serde_json::json!({ "hosts": hosts }))
    }
    #[cfg(not(feature = "cache"))]
    {
        let _ = (gw, tenant, host);
        json(
            StatusCode::NOT_IMPLEMENTED,
            &error_body("this gateway was built without the cache"),
        )
    }
}

/// Most paths one `/cache/paths` answer lists.
const MAX_PATHS_LIMIT: usize = 100;
const DEFAULT_PATHS_LIMIT: usize = 20;

/// `GET /cache/paths?tenant=..&host=..&prefix=/..&limit=..`: the paths
/// cached for a tenant's host (shared memory tier only, no query strings,
/// no visitor's private pages), most recently used first.
async fn cache_paths(query: Option<&str>, gw: Arc<Gateway>) -> Response<Body> {
    let bad = |m: &str| json(StatusCode::UNPROCESSABLE_ENTITY, &error_body(m));
    let (mut tenant, mut host, mut prefix, mut limit) = (None, None, None, None);
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let Some(v) = percent_decode(v) else {
            return bad("the query is not valid percent-encoded UTF-8");
        };
        let taken = match k {
            "tenant" => tenant.replace(v),
            "host" => host.replace(v),
            "prefix" => prefix.replace(v),
            "limit" => limit.replace(v),
            _ => {
                return bad("only the parameters tenant, host, prefix and limit are known");
            }
        };
        if taken.is_some() {
            return bad("each parameter may be given once");
        }
    }
    let (Some(tenant), Some(host)) = (tenant, host) else {
        return bad("tenant and host are required");
    };
    if tenant.is_empty() || tenant.len() > 253 || host.is_empty() || host.len() > 253 {
        return bad("tenant and host: 1 to 253 characters");
    }
    let prefix = prefix.unwrap_or_else(|| "/".to_owned());
    if !prefix.starts_with('/') || prefix.len() > 512 || prefix.contains('\0') {
        return bad("prefix must start with / and be at most 512 characters");
    }
    let limit = match limit {
        None => DEFAULT_PATHS_LIMIT,
        Some(l) => match l.parse::<usize>() {
            Ok(n) if (1..=MAX_PATHS_LIMIT).contains(&n) => n,
            _ => return bad("limit must be a number from 1 to 100"),
        },
    };
    #[cfg(feature = "cache")]
    {
        // The scan locks shards: not on an async thread.
        let paths =
            tokio::task::spawn_blocking(move || gw.cache_paths(&tenant, &host, &prefix, limit))
                .await
                .unwrap_or_default();
        json(StatusCode::OK, &serde_json::json!({ "paths": paths }))
    }
    #[cfg(not(feature = "cache"))]
    {
        let _ = (gw, tenant, host, prefix, limit);
        json(
            StatusCode::NOT_IMPLEMENTED,
            &error_body("this gateway was built without the cache"),
        )
    }
}

/// A query value with `%XX` escapes resolved (`+` stays a plus: paths
/// use it literally). `None` when it is not UTF-8 or an escape is cut.
fn percent_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3)?;
            let h = std::str::from_utf8(h).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// An endpoint that belongs to a module the live document disables.
fn module_disabled(m: ModuleId) -> Response<Body> {
    json(
        StatusCode::NOT_FOUND,
        &serde_json::json!({
            "error": format!("the {m} module is disabled in the configuration"),
            "module": m,
        }),
    )
}

fn error_body(msg: &str) -> serde_json::Value {
    serde_json::json!({ "error": msg })
}

fn text(code: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(full(body.into()));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn json<T: serde::Serialize + ?Sized>(code: StatusCode, value: &T) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut r = Response::new(full(body));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_written_only_over_mtls_the_socket_or_loopback() {
        assert!(Channel::MutualTls.may_write_content());
        assert!(Channel::UnixSocket.may_write_content());
        for ok in ["127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = ok.parse().expect("ip");
            assert!(Channel::Tcp(ip).may_write_content(), "{ok}");
        }
        for refused in [
            "10.0.0.5",
            "192.168.1.2",
            "0.0.0.0",
            "::",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = refused.parse().expect("ip");
            assert!(!Channel::Tcp(ip).may_write_content(), "{refused}");
        }
    }

    /// Whoever holds every place without a request loses them in time; until
    /// then a connection more is closed at once, not kept waiting.
    #[tokio::test]
    async fn admin_connections_are_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let two = Places::of(2, 1);
        tokio::spawn(serve_within(two, l, Gateway::new(None), None));
        let ask = |mut s: tokio::net::TcpStream| async move {
            let _ = s
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
                .await;
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.unwrap_or(0);
            (buf[..n].starts_with(b"HTTP/1.1 200"), s)
        };
        let connect = || async { tokio::net::TcpStream::connect(addr).await.expect("connect") };
        let (ok, first) = ask(connect().await).await;
        assert!(ok);
        let (ok, _second) = ask(connect().await).await;
        assert!(ok);
        let (ok, _) = ask(connect().await).await;
        assert!(!ok, "a third one was served");
        drop(first);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !ask(connect().await).await.0 {
            assert!(std::time::Instant::now() < deadline, "the place came back");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// One machine cannot keep the others out; this one is not counted.
    #[test]
    fn one_address_has_a_part_of_the_admin_places() {
        let places = Places::of(6, 2);
        let of = |a: &str| places.take(Some(a.parse().expect("address")));
        let one = [of("192.0.2.1"), of("::ffff:192.0.2.1")];
        assert!(one.iter().all(Option::is_some));
        assert!(of("192.0.2.1").is_none());
        let other = of("192.0.2.2");
        assert!(other.is_some());
        let here = [of("127.0.0.1"), of("::1"), places.take(None)];
        assert!(here.iter().all(Option::is_some));
        assert!(of("192.0.2.3").is_none(), "six are taken");
        drop(one);
        assert!(of("192.0.2.1").is_some());
    }

    #[test]
    fn token_comparison() {
        assert!(AdminToken::new("short").is_err());
        let t = AdminToken::new("0123456789abcdef0123456789abcdef").expect("long enough");
        let ok = HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef");
        let bad = HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdeX");
        let longer = HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef0");
        let basic = HeaderValue::from_static("Basic 0123456789abcdef0123456789abcdef");
        assert!(t.matches(Some(&ok)));
        assert!(!t.matches(Some(&bad)));
        assert!(!t.matches(Some(&longer)));
        assert!(!t.matches(Some(&basic)));
        assert!(!t.matches(None));
    }
}

#[cfg(all(test, unix))]
mod unix_socket_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn the_admin_socket_is_owner_and_group_only_and_never_replaces_a_file() {
        let dir = std::env::temp_dir().join(format!("pgw-adm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("a.sock");
        let _ = std::fs::remove_file(&sock);
        drop(bind_unix(&sock).expect("bind"));
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        // A stale socket from a previous run is replaced.
        let l = bind_unix(&sock).expect("rebind over a stale socket");
        // A regular file is not.
        let file = dir.join("f");
        std::fs::write(&file, b"keep").unwrap();
        assert!(bind_unix(&file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");

        // It answers, and the token is still required.
        let gw = Gateway::new(None);
        let token = AdminToken::new(&"t".repeat(32)).unwrap();
        tokio::spawn(serve_unix(l, gw, Some(token)));
        let ask = |auth: Option<String>| {
            let sock = sock.clone();
            async move {
                let s = tokio::net::UnixStream::connect(&sock).await.unwrap();
                let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
                    .await
                    .unwrap();
                tokio::spawn(conn);
                let mut r = Request::get("/status").header(header::HOST, "localhost");
                if let Some(a) = auth {
                    r = r.header(header::AUTHORIZATION, a);
                }
                let req = r.body(http_body_util::Empty::<Bytes>::new()).unwrap();
                send.send_request(req).await.unwrap().status()
            }
        };
        assert_eq!(ask(None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            ask(Some(format!("Bearer {}", "t".repeat(32)))).await,
            StatusCode::OK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
