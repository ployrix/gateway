//! The immutable, compiled form of a configuration that requests read.

use crate::balancer::{Balancer, Endpoint};
use crate::client::ProxyClient;
use crate::endpoint::EndpointAddr;
use crate::health::TargetHealth;
use crate::metrics::{Metrics, RouteMetrics};
use crate::middleware::CompiledMiddlewares;
use crate::resolve::Expanded;
use crate::router::{Action, CompiledRoute, Rewrite, Router, Wanted};
use crate::tls::CertStore;
use ployrix_gateway_config::path_regex::PathRegex;
use ployrix_gateway_config::{GatewayConfig, Limits, ListenerProtocol, ModuleSet, RouteAction};
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
pub struct Snapshot {
    pub generation: u64,
    pub config: Arc<GatewayConfig>,
    pub listeners: HashMap<Arc<str>, ListenerTable>,
    pub upstreams: HashMap<Arc<str>, Arc<UpstreamRt>>,
    /// Where the UDP routes lead, all of them, their upstreams' fallbacks
    /// included, each with one of the routes: nobody there is a client.
    pub udp_targets: HashMap<SocketAddr, Box<str>>,
    pub certs: CertStore,
    pub limits: Limits,
    /// The modules the document has on. Disabled modules are already
    /// absent from the compiled tables, so the request path never needs
    /// to look; when it does, this is a plain bit test on a copied value.
    pub modules: ModuleSet,
    /// Shared with the ACME task; the same object in every snapshot.
    pub challenges: Arc<crate::acme::Challenges>,
    /// The access log file, when one is configured for the process.
    pub access_log: Option<Arc<crate::access_log::AccessLog>>,
    /// Who is watching requests now; the same object in every snapshot.
    pub recent: Arc<crate::recent::Recent>,
    /// Query parameters that carry API keys on some route
    /// (`api_key.query_parameter`): masked in the access log.
    pub log_masked_query: Box<[Box<str>]>,
    /// The response cache, when the document configures one; the same
    /// object across reloads.
    #[cfg(feature = "cache")]
    pub cache: Option<Arc<crate::cache::Cache>>,
    /// Memory shedding's state while `limits.memory_shedding` is on; the
    /// same object across reloads. `None`: off, requests never look.
    pub pressure: Option<Arc<crate::memory::Pressure>>,
    /// Clients no route answers (`blocklist`).
    pub blocklist: Option<Arc<crate::blocklist::Blocklist>>,
}

#[derive(Debug)]
pub struct ListenerTable {
    pub protocol: ListenerProtocol,
    /// Peers whose forwarding headers (and PROXY header) are believed;
    /// `None` when nobody is.
    pub trusted: Option<Arc<crate::net::Networks>>,
    pub proxy_protocol: bool,
    /// `http3.advertise_port`: the port `Alt-Svc` names instead of the
    /// listener's own.
    pub h3_advertise_port: Option<u16>,
    pub router: Router,
    /// Routes of a `tcp` listener.
    pub tcp: crate::tcp::TcpTable,
    /// The route of a `udp` listener.
    pub udp: Option<Arc<crate::udp::UdpRouteRt>>,
    /// Requests that matched no route.
    pub unmatched: RouteMetrics,
}

#[derive(Debug)]
pub struct UpstreamRt {
    pub id: Arc<str>,
    pub balancer: Balancer,
    /// Visitors stay on their target (`sticky`).
    pub sticky: Option<Box<crate::sticky::Sticky>>,
    /// The upstream has an active health check (`health_check`). Without
    /// one its targets are never probed: nothing is known about them
    /// until a request fails.
    pub health_checked: bool,
    pub response_header_timeout: Duration,
    /// Budget for all attempts of one request until response headers
    /// (`timeouts.total_ms`); `None`: off.
    pub total: Option<Duration>,
    /// Longest wait for the next piece of a response body; `None`: off.
    pub response_body_idle: Option<Duration>,
    /// For TCP routes, which connect without the HTTP client.
    pub connect_timeout: Duration,
    pub client: ProxyClient,
    /// Requests go out as HTTP/2.
    pub h2: bool,
    pub metrics: Arc<Metrics>,
    /// Takes the traffic while no target is available.
    pub fallback: Option<Arc<str>>,
    /// The upstream's concurrency limit (`limits.max_connections`); `None`
    /// when off.
    pub(crate) gate: Option<Arc<crate::overload::Gate>>,
}

/// The AI Gateway's runtime for routes with the `ai` action.
#[cfg(feature = "ai-gateway")]
pub type AiCtx<'a> = Option<&'a Arc<crate::ai_gateway::AiRuntime>>;
#[cfg(not(feature = "ai-gateway"))]
pub type AiCtx<'a> = Option<&'a std::convert::Infallible>;

impl Snapshot {
    /// The state before any configuration was applied: no listeners, no
    /// routes.
    pub fn empty() -> Self {
        Self {
            generation: 0,
            config: Arc::new(GatewayConfig::empty()),
            listeners: HashMap::new(),
            upstreams: HashMap::new(),
            udp_targets: HashMap::new(),
            certs: CertStore::default(),
            limits: Limits::default(),
            modules: ModuleSet::defaults(),
            challenges: Arc::default(),
            access_log: None,
            recent: Arc::default(),
            log_masked_query: Box::default(),
            #[cfg(feature = "cache")]
            cache: None,
            pressure: None,
            blocklist: None,
        }
    }

    /// Builds the tables. `cfg` must have passed validation; `targets` holds
    /// the concrete targets of every upstream, `health` a handle for each of
    /// them and `client_for` a client for every upstream.
    #[allow(clippy::too_many_arguments)]
    pub fn compile(
        generation: u64,
        cfg: Arc<GatewayConfig>,
        certs: CertStore,
        targets: &HashMap<Arc<str>, Vec<Expanded>>,
        health: &HashMap<(Arc<str>, EndpointAddr), Arc<TargetHealth>>,
        mut client_for: impl FnMut(&ployrix_gateway_config::Upstream) -> ProxyClient,
        metrics: &Arc<Metrics>,
        guards: &crate::login_guard::Registry,
        rates: &crate::middleware::RateStates,
        gates: &crate::overload::Gates,
        error_files: &HashMap<String, Arc<std::collections::BTreeMap<String, String>>>,
        geoip: &crate::geoip::Databases,
        api: crate::middleware::ApiCtx<'_>,
        ai: AiCtx<'_>,
    ) -> Self {
        #[cfg(not(feature = "ai-gateway"))]
        let _ = ai;
        let mut guarded = std::collections::HashSet::new();
        // A directory's passwords are guarded by the strictest numbers of
        // the routes that ask for them: a route that allows more, or
        // forgets sooner, is no way around the others.
        let mut directory_numbers: HashMap<&str, crate::login_guard::Numbers> = HashMap::new();
        for r in &cfg.routes {
            if let Some(g) = r.middlewares.guard()
                && let Some(l) = &r.middlewares.ldap
            {
                let n = (&g).into();
                directory_numbers
                    .entry(&l.directory)
                    .and_modify(|have| *have = have.strictest(n))
                    .or_insert(n);
            }
        }
        let rule_hash = std::hash::RandomState::new();
        let mut limited = std::collections::HashSet::new();
        let mut gated = std::collections::HashSet::new();
        let mut upstreams = HashMap::new();
        for u in &cfg.upstreams {
            let id: Arc<str> = u.id.as_str().into();
            let concrete = targets.get(&id).map(Vec::as_slice).unwrap_or_default();
            let endpoints: Vec<Endpoint> = concrete
                .iter()
                .map(|t| Endpoint {
                    address: t.address.clone(),
                    name: t.name.clone(),
                    health: health
                        .get(&(id.clone(), t.address.clone()))
                        .cloned()
                        .unwrap_or_else(|| Arc::new(TargetHealth::new(u.health_check.is_none()))),
                })
                .collect();
            let weights: Vec<u32> = concrete.iter().map(|t| t.weight).collect();
            upstreams.insert(
                id.clone(),
                Arc::new(UpstreamRt {
                    sticky: u
                        .sticky
                        .as_ref()
                        .map(|s| Box::new(crate::sticky::Sticky::new(s, &id, &endpoints))),
                    id,
                    health_checked: u.health_check.is_some(),
                    balancer: Balancer::new(
                        endpoints,
                        &weights,
                        u.balancing,
                        u.passive_health.clone(),
                    )
                    .hashing_by(&u.hash_by),
                    response_header_timeout: Duration::from_millis(u.timeouts.response_header_ms),
                    total: (u.timeouts.total_ms > 0)
                        .then(|| Duration::from_millis(u.timeouts.total_ms)),
                    response_body_idle: (u.timeouts.response_body_idle_ms != 0)
                        .then(|| Duration::from_millis(u.timeouts.response_body_idle_ms)),
                    connect_timeout: Duration::from_millis(u.timeouts.connect_ms),
                    client: client_for(u),
                    h2: u.protocol.is_h2(),
                    metrics: metrics.clone(),
                    fallback: u.fallback.as_deref().map(Arc::from),
                    gate: ployrix_gateway_config::UpstreamLimits::resolve(
                        u.limits.as_ref(),
                        cfg.limits.protection,
                    )
                    .map(|c| gates.get(format!("upstream:{}", u.id), c, &mut gated)),
                }),
            );
        }

        let mut listeners: HashMap<Arc<str>, ListenerTable> = cfg
            .listeners
            .iter()
            .map(|l| {
                (
                    Arc::from(l.name.as_str()),
                    ListenerTable {
                        protocol: l.protocol,
                        // Validated: entries parse.
                        trusted: crate::net::Networks::parse(&l.trusted_proxies)
                            .ok()
                            .filter(|n| !n.is_empty())
                            .map(Arc::new),
                        proxy_protocol: l.proxy_protocol,
                        h3_advertise_port: l.http3.as_ref().and_then(|h| h.advertise_port),
                        router: Router::default(),
                        tcp: crate::tcp::TcpTable::default(),
                        udp: None,
                        unmatched: metrics
                            .route(&l.name, ployrix_gateway_config::UNMATCHED_ROUTE_LABEL),
                    },
                )
            })
            .collect();
        let unknown_clients: std::collections::HashSet<&String> = cfg
            .listeners
            .iter()
            .filter(|l| l.client_address_unknown)
            .map(|l| &l.name)
            .collect();
        #[cfg(feature = "hosting")]
        let mut pools = crate::php::Pools::default();
        for r in &cfg.routes {
            let mut broken = false;
            let action = match &r.action {
                RouteAction::Forward { upstream, rewrite } => {
                    let rewrite = rewrite.as_ref().map(|rw| Rewrite::new(rw, &r.path_prefix));
                    let rewrite = rewrite.transpose().unwrap_or_else(|e| {
                        tracing::error!(route = %r.id, error = %e, "the rewrite does not compile; the route answers 503");
                        broken = true;
                        None
                    });
                    let resolved = upstreams.get(upstream.as_str()).cloned();
                    let fallback = resolved
                        .as_ref()
                        .and_then(|u| u.fallback.as_deref())
                        .and_then(|fb| upstreams.get(fb))
                        .cloned();
                    Action::Forward {
                        behind: ployrix_gateway_config::waf::behind_hop(upstream)
                            .filter(|_| r.waf.as_ref().is_some_and(|p| p.is_on()))
                            .and_then(|app| upstreams.get(app))
                            .cloned(),
                        upstream: upstream.as_str().into(),
                        resolved,
                        fallback,
                        rewrite,
                        retry: r
                            .retry
                            .as_ref()
                            .map(|p| Box::new(crate::retry::RetryRt::new(p, &r.id, metrics))),
                        mirror: r.mirror.as_ref().map(|p| {
                            Box::new((
                                crate::mirror::MirrorRt::new(
                                    p,
                                    &r.middlewares.identity_headers(),
                                    (r.middlewares.api_key.as_ref())
                                        .is_some_and(|k| k.query_parameter.is_some()),
                                    &r.id,
                                    metrics,
                                ),
                                upstreams.get(p.upstream.as_str()).cloned(),
                            ))
                        }),
                    }
                }
                RouteAction::Respond { status, body } => {
                    let code = http::StatusCode::from_u16(*status)
                        .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
                    match body {
                        Some(b) => Action::RespondText(code, bytes::Bytes::from(b.clone())),
                        None => Action::Respond(code),
                    }
                }
                RouteAction::Redirect {
                    to,
                    status,
                    keep_query,
                } => match (
                    http::StatusCode::from_u16(*status),
                    http::HeaderValue::from_str(to),
                ) {
                    (Ok(status), Ok(location)) => Action::Redirect {
                        status,
                        location,
                        keep_query: *keep_query,
                    },
                    // Validation rules both out; should one get here, the
                    // route answers an error rather than a redirect with
                    // no target.
                    _ => {
                        tracing::error!(route = %r.id, "redirect route does not compile; it answers 500");
                        Action::Respond(http::StatusCode::INTERNAL_SERVER_ERROR)
                    }
                },
                RouteAction::RedirectHttps { status } => Action::RedirectHttps {
                    status: http::StatusCode::from_u16(*status)
                        .unwrap_or(http::StatusCode::PERMANENT_REDIRECT),
                },
                #[cfg(feature = "hosting")]
                RouteAction::Static(s) => {
                    let mut site = crate::static_files::Site::new(s);
                    if r.middlewares.browser_cache.is_some() {
                        site.mark_not_modified();
                    }
                    Action::Static(Arc::new(site))
                }
                #[cfg(feature = "hosting")]
                RouteAction::Php(s) => {
                    let mut site = crate::php::PhpSite::new(s, &mut pools);
                    if r.middlewares.browser_cache.is_some() {
                        site.mark_not_modified();
                    }
                    Action::Php(Arc::new(site))
                }
                #[cfg(not(feature = "hosting"))]
                RouteAction::Static(_) | RouteAction::Php(_) => Action::Unavailable,
                // An AI route without its runtime (validation rules that
                // out) stays in the table and answers 503 behind its own
                // matchers and middlewares: left out, its requests would
                // go to a broader route of the host or another tenant's
                // catch-all.
                #[cfg(feature = "ai-gateway")]
                RouteAction::Ai(a) => {
                    match crate::ai_gateway::RouteAi::compile(a, ai, &r.tenant, &r.path_prefix) {
                        Ok(rt) => Action::Ai(Arc::new(rt)),
                        Err(e) => {
                            tracing::error!(route = %r.id, error = %e, "AI route does not compile; it answers 503");
                            Action::Respond(http::StatusCode::SERVICE_UNAVAILABLE)
                        }
                    }
                }
                // Refused at apply by a build without the module.
                #[cfg(not(feature = "ai-gateway"))]
                RouteAction::Ai(_) => Action::Respond(http::StatusCode::NOT_IMPLEMENTED),
            };
            // Validation guarantees that conditions, rewrites, middlewares
            // and security headers compile. Should one not, the route keeps its
            // place behind its hosts and path and answers 503 without
            // middlewares: left out, its requests would go to a broader
            // route of the host or another tenant's catch-all, and served
            // without its conditions or middlewares it would fail open. A
            // new write whose conditions do not compile is refused before
            // this ([`unplaceable_routes`]), so only a stored document can
            // get here with one; the route then matches on hosts and path
            // alone.
            let (headers, methods, path_regex) = match route_conditions(r) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(route = %r.id, error = %e, "route conditions do not compile; the route answers 503 on its hosts and path");
                    broken = true;
                    (Box::default(), Box::default(), None)
                }
            };
            let middlewares = if broken {
                None
            } else {
                let service = r
                    .middlewares
                    .forward_auth
                    .as_ref()
                    .map(|f| {
                        crate::forward_auth::ForwardAuth::new(
                            f,
                            upstreams.get(f.upstream.as_str()).cloned(),
                            &r.id,
                            metrics,
                        )
                    })
                    .transpose();
                match service.and_then(|service| {
                    CompiledMiddlewares::compile(
                        &r.middlewares,
                        error_files.get(&r.id).map(|f| &**f),
                        Some(crate::middleware::GeoCtx {
                            db: geoip,
                            route: &r.id,
                            metrics,
                        }),
                        api,
                        service,
                        r,
                    )
                }) {
                    Ok(m) => m.map(|mut m| {
                        if let Some(limit) = &r.middlewares.rate_limit {
                            m.keep_rate_state(rates, &r.tenant, &r.id, limit, &mut limited);
                        }
                        if let Some(g) = &r.middlewares.guard() {
                            use crate::login_guard::{Guard, Registry};
                            let mut counts = |key: String| {
                                guarded.insert(key.clone());
                                guards.state(key)
                            };
                            let of_route = counts(Registry::route(&r.tenant, &r.id));
                            // A password of a directory is the same one on
                            // every route that asks for it.
                            let of_directory = r.middlewares.ldap.as_ref().map(|l| {
                                let numbers = directory_numbers
                                    .get(l.directory.as_str())
                                    .copied()
                                    .unwrap_or_else(|| (&*g).into());
                                (counts(Registry::directory(&l.directory)), numbers)
                            });
                            m.guard = Some(Arc::new(Guard::new(g, of_route, of_directory)));
                        }
                        Arc::new(m)
                    }),
                    Err(e) => {
                        tracing::error!(route = %r.id, error = %e, "middlewares do not compile; the route answers 503");
                        broken = true;
                        None
                    }
                }
            };
            let security = if broken {
                None
            } else {
                match cfg.route_security_headers(&r.middlewares).map(|s| {
                    crate::security_headers::Policy::compile(&s, &r.middlewares.response_headers)
                }) {
                    None | Some(Ok(None)) => None,
                    Some(Ok(Some(p))) => Some(Arc::new(p)),
                    Some(Err(e)) => {
                        tracing::error!(route = %r.id, error = %e, "security headers do not compile; the route answers 503");
                        broken = true;
                        None
                    }
                }
            };
            let (action, middlewares, security) = if broken {
                (
                    Arc::new(Action::Respond(http::StatusCode::SERVICE_UNAVAILABLE)),
                    None,
                    None,
                )
            } else {
                (Arc::new(action), middlewares, security)
            };
            let gate = ployrix_gateway_config::RouteLimits::resolve(
                r.limits.as_ref(),
                cfg.limits.protection,
            )
            .map(|c| gates.get(format!("route:{}\u{0}{}", r.tenant, r.id), c, &mut gated));
            let tenant_gate = match cfg.limits.tenant_max_in_flight(&r.tenant) {
                0 => None,
                max => Some(gates.get(
                    format!("tenant:{}", r.tenant),
                    ployrix_gateway_config::Concurrency {
                        max,
                        max_queue: 0,
                        queue_timeout_ms: 0,
                    },
                    &mut gated,
                )),
            };
            let allows_by_address = !r.middlewares.ip_allowlist.is_empty()
                || r.middlewares
                    .countries
                    .as_ref()
                    .is_some_and(|c| !c.allow.is_empty())
                || r.middlewares
                    .asn
                    .as_ref()
                    .is_some_and(|c| !c.allow.is_empty());
            let rules: Box<[u64]> = r
                .access_rules()
                .iter()
                .map(|rule| rule_hash.hash_one(rule))
                .collect();
            for l in &r.listeners {
                let Some(table) = listeners.get_mut(l.as_str()) else {
                    continue;
                };
                // On a listener whose client addresses are its peers' (a
                // balancer's), an allow rule the balancer passes would let
                // every relayed client through: the route refuses there.
                let (action, middlewares) = if allows_by_address && unknown_clients.contains(l) {
                    (Arc::new(Action::Respond(http::StatusCode::FORBIDDEN)), None)
                } else {
                    (action.clone(), middlewares.clone())
                };
                let compiled = Arc::new(CompiledRoute {
                    id: r.id.as_str().into(),
                    tenant: r.tenant.as_str().into(),
                    path_prefix: r.path_prefix.as_str().into(),
                    path_exact: r.path_exact,
                    path_regex: path_regex.clone(),
                    priority: r.priority,
                    headers: headers.clone(),
                    query: r
                        .query
                        .iter()
                        .map(|q| crate::router::condition(&q.name, &q.value))
                        .collect(),
                    methods: methods.clone(),
                    middlewares: middlewares.clone(),
                    action: action.clone(),
                    metrics: metrics.route(l, &r.id),
                    gate: gate.clone(),
                    tenant_gate: tenant_gate.clone(),
                    max_body: r.limits.as_ref().and_then(|l| l.max_request_body_bytes),
                    security: security.clone(),
                    flat_ok: crate::router::flat_ok(&action, middlewares.as_deref()),
                    rules: rules.clone(),
                });
                for h in &r.hosts {
                    table.router.insert(h, compiled.clone());
                }
            }
        }
        for r in &cfg.tcp_routes {
            let compiled = Arc::new(crate::tcp::TcpRouteRt::new(r));
            for l in &r.listeners {
                if let Some(table) = listeners.get_mut(l.as_str()) {
                    table.tcp.insert(&r.sni, &compiled);
                }
            }
        }
        for r in &cfg.udp_routes {
            let compiled = Arc::new(crate::udp::UdpRouteRt::new(r));
            for l in &r.listeners {
                if let Some(table) = listeners.get_mut(l.as_str()) {
                    table.udp = Some(compiled.clone());
                }
            }
        }
        let mut udp_targets = HashMap::new();
        for r in &cfg.udp_routes {
            let up = upstreams.get(r.upstream.as_str());
            let fallback = up.and_then(|up| upstreams.get(up.fallback.as_ref()?));
            for e in [up, fallback]
                .into_iter()
                .flatten()
                .flat_map(|up| up.balancer.endpoints())
            {
                if let Some(a) = e.address.tcp() {
                    let a = SocketAddr::new(a.ip().to_canonical(), a.port());
                    udp_targets.entry(a).or_insert_with(|| r.id.as_str().into());
                }
            }
        }
        let kept = Arc::new(crate::router::Owners::of(&cfg));
        // Only a catch-all that passes TLS on asks for them.
        let mut raw = cfg.tcp_routes.iter();
        let raw = raw.any(|r| r.sni.is_empty() && r.tls.is_none());
        let everybody = raw.then(|| crate::router::Owners::everybody(&cfg));
        let everybody = Arc::new(everybody.unwrap_or_default());
        for t in listeners.values_mut() {
            t.router.finish();
            let https = t.protocol == ployrix_gateway_config::ListenerProtocol::Https;
            t.router.keep(&kept, https);
            t.tcp.keep(&kept, &everybody);
        }
        guards.retain(&guarded);
        rates.retain(&limited);
        gates.retain(&gated);
        let log_masked_query = masked_query(&cfg);
        Self {
            generation,
            limits: cfg.limits.clone(),
            modules: cfg.enabled_modules(),
            config: cfg,
            listeners,
            upstreams,
            udp_targets,
            certs,
            challenges: Arc::default(),
            access_log: None,
            recent: Arc::default(),
            log_masked_query,
            #[cfg(feature = "cache")]
            cache: None,
            pressure: None,
            blocklist: None,
        }
    }
}

/// A route's header, method and path conditions, compiled.
type Conditions = (
    Box<[(http::HeaderName, Wanted)]>,
    Box<[http::Method]>,
    Option<Arc<PathRegex>>,
);

fn route_conditions(r: &ployrix_gateway_config::Route) -> Result<Conditions, String> {
    let headers = r
        .headers
        .iter()
        .map(|h| {
            let want = match &h.regex {
                Some(p) => PathRegex::shared_value(p)
                    .map(Wanted::Like)
                    .map_err(|e| format!("header condition '{}': {e}", h.name))?,
                None => http::HeaderValue::try_from(h.value.as_str())
                    .map(Wanted::Exactly)
                    .map_err(|_| {
                        format!(
                            "header condition '{}' has a value that does not parse",
                            h.name
                        )
                    })?,
            };
            Ok((
                http::HeaderName::try_from(h.name.as_str())
                    .map_err(|_| format!("header condition '{}' is not a header name", h.name))?,
                match h.joined {
                    true => Wanted::Joined(Box::new(want)),
                    false => want,
                },
            ))
        })
        .collect::<Result<_, String>>()?;
    let methods = r
        .methods
        .iter()
        .map(|m| {
            http::Method::from_bytes(m.as_bytes())
                .map_err(|_| format!("method condition '{m}' is not a method"))
        })
        .collect::<Result<_, String>>()?;
    let path_regex = r
        .path_regex
        .as_deref()
        .map(|p| PathRegex::shared_path(p).map_err(|e| format!("path_regex: {e}")))
        .transpose()?;
    Ok((headers, methods, path_regex))
}

/// The routes whose matchers (header, method and path conditions) do not
/// compile, so they cannot be placed as written. An apply of a new write
/// with one is refused before anything changes (the previous
/// configuration keeps serving); validation already refuses such
/// documents, this keeps it so should the two ever disagree. A stored
/// document is not refused for it: at start that would leave the gateway
/// with no configuration, so [`Snapshot::compile`] places such a route on
/// its hosts and path, answering 503.
///
/// The expressions come back too: while they are kept, [`Snapshot::compile`]
/// does not build them a second time.
pub fn unplaceable_routes(
    cfg: &GatewayConfig,
) -> (
    Vec<ployrix_gateway_config::ConfigError>,
    Vec<Arc<PathRegex>>,
) {
    let (mut bad, mut expressions) = (Vec::new(), Vec::new());
    for (i, r) in cfg.routes.iter().enumerate() {
        match route_conditions(r) {
            Ok((headers, _, path)) => {
                let like = headers
                    .into_iter()
                    .filter_map(|(_, w)| w.expression().cloned());
                expressions.extend(like.chain(path));
            }
            Err(e) => bad.push(ployrix_gateway_config::ConfigError {
                path: format!("routes[{i}]"),
                message: format!("route '{}': {e}", r.id),
            }),
        }
    }
    (bad, expressions)
}

/// Every route's API key query parameter, once.
fn masked_query(cfg: &GatewayConfig) -> Box<[Box<str>]> {
    let mut out: Vec<Box<str>> = Vec::new();
    for r in &cfg.routes {
        if let Some(q) = r
            .middlewares
            .api_key
            .as_ref()
            .and_then(|k| k.query_parameter.as_deref())
            && !out.iter().any(|o| &**o == q)
        {
            out.push(q.into());
        }
    }
    out.into_boxed_slice()
}

#[cfg(all(test, feature = "ai-gateway"))]
mod tests {
    use super::*;

    /// An `ai` route that does not compile (here: no AI runtime) stays in
    /// the table with its matchers and middlewares and answers 503; left
    /// out, its requests would go to the broader route of the same host.
    #[test]
    fn an_ai_route_that_does_not_compile_answers_503_in_its_place() {
        let cfg: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [
                {"id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "path_prefix": "/v1", "middlewares": {"ip_allowlist": ["10.0.0.0/8"]},
                 "action": {"type": "ai", "models": ["chat"]}},
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "action": {"type": "respond", "status": 200}}
            ]
        }))
        .expect("parses");
        let snap = Snapshot::compile(
            1,
            Arc::new(cfg),
            CertStore::default(),
            &HashMap::new(),
            &HashMap::new(),
            |_| -> ProxyClient { unreachable!("no upstreams") },
            &Arc::new(Metrics::new()),
            &crate::login_guard::Registry::default(),
            &crate::middleware::RateStates::default(),
            &crate::overload::Gates::default(),
            &HashMap::new(),
            &crate::geoip::Databases::default(),
            None,
            None,
        );
        let table = &snap.listeners["web"];
        let found = table
            .router
            .find(
                "a.test",
                &http::Method::POST,
                "/v1/chat/completions",
                None,
                &http::HeaderMap::new(),
            )
            .expect("the route is still there");
        assert_eq!(&*found.id, "llm");
        assert!(matches!(
            *found.action,
            Action::Respond(http::StatusCode::SERVICE_UNAVAILABLE)
        ));
        assert!(found.middlewares.is_some(), "its allow list still applies");
    }
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    fn compile(doc: serde_json::Value) -> Snapshot {
        let cfg: GatewayConfig = serde_json::from_value(doc).expect("parses");
        Snapshot::compile(
            1,
            Arc::new(cfg),
            CertStore::default(),
            &HashMap::new(),
            &HashMap::new(),
            |_| -> ProxyClient { unreachable!("no upstreams") },
            &Arc::new(Metrics::new()),
            &crate::login_guard::Registry::default(),
            &crate::middleware::RateStates::default(),
            &crate::overload::Gates::default(),
            &HashMap::new(),
            &crate::geoip::Databases::default(),
            None,
            None,
        )
    }

    /// `guarded` on `/admin` (its `extra` broken in the given way, which
    /// validation would refuse) beside the host's catch-all `site`.
    fn doc(guarded: serde_json::Value) -> serde_json::Value {
        let mut route = serde_json::json!({
            "id": "guarded", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
            "path_prefix": "/admin", "methods": ["GET"],
            "action": {"type": "respond", "status": 200, "body": "secret"}
        });
        for (k, v) in guarded.as_object().expect("object") {
            route[k] = v.clone();
        }
        serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [
                route,
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "action": {"type": "respond", "status": 200}}
            ]
        })
    }

    fn found<'a>(
        snap: &'a Snapshot,
        method: &http::Method,
        headers: &http::HeaderMap,
    ) -> &'a CompiledRoute {
        snap.listeners["web"]
            .router
            .find("a.test", method, "/admin/x", None, headers)
            .expect("a route matches")
    }

    fn answers_503(r: &CompiledRoute) {
        assert_eq!(&*r.id, "guarded", "its requests do not go to the catch-all");
        assert!(matches!(
            *r.action,
            Action::Respond(http::StatusCode::SERVICE_UNAVAILABLE)
        ));
        assert!(r.middlewares.is_none() && r.security.is_none());
    }

    /// Middlewares that do not compile (here: `countries` without a
    /// country database) leave the route in place answering 503, behind
    /// its own conditions.
    #[test]
    fn a_route_whose_middlewares_do_not_compile_answers_503_in_its_place() {
        let snap = compile(doc(
            serde_json::json!({"middlewares": {"countries": {"allow": ["IT"]}}}),
        ));
        let none = http::HeaderMap::new();
        answers_503(found(&snap, &http::Method::GET, &none));
        // Its method condition still holds.
        assert_eq!(&*found(&snap, &http::Method::POST, &none).id, "site");
    }

    #[test]
    fn a_route_whose_security_headers_do_not_compile_answers_503_in_its_place() {
        let snap = compile(doc(
            serde_json::json!({"middlewares": {"security_headers": {
                "profile": "custom", "content_security_policy": "default-src\n'self'"
            }}}),
        ));
        answers_503(found(&snap, &http::Method::GET, &http::HeaderMap::new()));
    }

    /// Conditions that do not compile refuse a new write
    /// ([`unplaceable_routes`]); a stored document still places the route
    /// on its hosts and path, answering 503 for every request there.
    #[test]
    fn a_route_whose_conditions_do_not_compile_is_unplaceable_and_answers_503_on_its_path() {
        for broken in [
            serde_json::json!({"headers": [{"name": "bad name", "value": "x"}]}),
            serde_json::json!({"methods": ["G E T"]}),
        ] {
            let d = doc(broken.clone());
            let cfg: GatewayConfig = serde_json::from_value(d.clone()).expect("parses");
            let (bad, _) = unplaceable_routes(&cfg);
            assert_eq!(bad.len(), 1, "{broken}: {bad:?}");
            assert_eq!(bad[0].path, "routes[0]");
            assert!(bad[0].message.starts_with("route 'guarded': "), "{bad:?}");
            let snap = compile(d);
            for m in [http::Method::GET, http::Method::POST] {
                answers_503(found(&snap, &m, &http::HeaderMap::new()));
            }
        }
        let cfg: GatewayConfig =
            serde_json::from_value(doc(serde_json::json!({}))).expect("parses");
        assert!(unplaceable_routes(&cfg).0.is_empty());
    }

    /// Building an expression takes a thousand times as long as the rest of
    /// a route, and a document may use one in all of them.
    #[test]
    fn an_expression_of_many_routes_is_built_once() {
        let route = |i: usize| {
            serde_json::json!({"id": format!("r{i}"), "tenant": "t", "listeners": ["web"],
                "hosts": [format!("h{i}.test")], "path_regex": "^/many/[a-z]+$",
                "headers": [{"name": "x-many", "regex": "^/many/[a-z]+$"}],
                "action": {"type": "respond", "status": 200}})
        };
        let cfg: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": (0..50).map(route).collect::<Vec<_>>()
        }))
        .expect("parses");
        let (bad, expressions) = unplaceable_routes(&cfg);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(expressions.len(), 100);
        let one = &expressions[0];
        assert!(expressions.iter().all(|x| Arc::ptr_eq(x, one)));
        let d = serde_json::to_value(&cfg).expect("json");
        let snap = compile(d);
        // Those of the check are those of the table.
        assert_eq!(Arc::strong_count(one), 200);
        drop(snap);
        assert_eq!(Arc::strong_count(one), 100);
    }
}
