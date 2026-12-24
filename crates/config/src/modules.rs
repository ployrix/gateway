//! Capability modules: the gateway's optional parts, switched on and off in
//! the document (`modules`) and described for the admin API and the panel.
//!
//! A module is *enabled* unless the document says otherwise (so documents
//! written before modules existed keep their meaning), *required* modules
//! cannot be switched off, and *planned* modules cannot be switched on yet.
//! Being enabled never starts anything by itself: the gateway builds a
//! module's runtime (tasks, clients, storage) only for the parts of the
//! document that use it. Disabling a module makes validation refuse any
//! such part, names every one of them, and makes the gateway stop what is
//! left of the module's runtime and close its admin endpoints.
//!
//! Cargo features stay the compile-time switch (binary size); this is the
//! runtime layer on top.

use crate::GatewayConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The modules the gateway knows, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    CoreProxy,
    LoadBalancing,
    HttpCache,
    ApiGateway,
    Waf,
    AdvancedAuth,
    AiGateway,
    McpGateway,
    ServiceDiscovery,
    Cluster,
    Observability,
    RequestDebugging,
    Admin,
}

/// Whether a module can be switched, and which way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    /// Always on; `enabled: false` is refused.
    Required,
    /// On unless the document disables it.
    Optional,
    /// Not in this version; `enabled: true` is refused.
    Planned,
}

/// A part of the panel that belongs to a module, so the panel can hide it
/// while the module is disabled. `path` is the panel's route (as in its
/// address bar after `#`); `fields`, when not empty, are the document
/// fields (dotted, relative to the item the page edits) of a page shared
/// with other modules that belong to this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NavHint {
    pub path: &'static str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub fields: &'static [&'static str],
}

macro_rules! page {
    ($path:literal) => {
        NavHint {
            path: $path,
            fields: &[],
        }
    };
}

/// What the registry knows about a module, independent of any document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ModuleInfo {
    pub id: ModuleId,
    pub title: &'static str,
    pub description: &'static str,
    pub availability: Availability,
    /// Modules that must be enabled while this one is.
    pub depends_on: &'static [ModuleId],
    /// The cargo feature that compiles the module in, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cargo_feature: Option<&'static str>,
    /// What the module costs when it is used (not when merely enabled).
    pub resources: &'static str,
    /// Where it is documented (relative to the repository's `docs/`).
    pub docs: &'static str,
    /// Panel sections that belong to it.
    pub navigation: &'static [NavHint],
    /// For planned modules: when they come, in words for users.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub planned: Option<&'static str>,
}

/// What validation says about every part of a document that uses the AI
/// Gateway when this build does not have it.
pub const AI_GATEWAY_NOT_BUILT: &str =
    "the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)";

impl ModuleId {
    pub const ALL: [ModuleId; 13] = [
        ModuleId::CoreProxy,
        ModuleId::LoadBalancing,
        ModuleId::HttpCache,
        ModuleId::ApiGateway,
        ModuleId::Waf,
        ModuleId::AdvancedAuth,
        ModuleId::AiGateway,
        ModuleId::McpGateway,
        ModuleId::ServiceDiscovery,
        ModuleId::Cluster,
        ModuleId::Observability,
        ModuleId::RequestDebugging,
        ModuleId::Admin,
    ];

    /// The name used in documents and APIs.
    pub const fn name(self) -> &'static str {
        match self {
            ModuleId::CoreProxy => "core_proxy",
            ModuleId::LoadBalancing => "load_balancing",
            ModuleId::HttpCache => "http_cache",
            ModuleId::ApiGateway => "api_gateway",
            ModuleId::Waf => "waf",
            ModuleId::AdvancedAuth => "advanced_auth",
            ModuleId::AiGateway => "ai_gateway",
            ModuleId::McpGateway => "mcp_gateway",
            ModuleId::ServiceDiscovery => "service_discovery",
            ModuleId::Cluster => "cluster",
            ModuleId::Observability => "observability",
            ModuleId::RequestDebugging => "request_debugging",
            ModuleId::Admin => "admin",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    /// Whether this build can validate and run the module. Only the AI
    /// Gateway (a preview behind the cargo feature `ai-gateway`) can be
    /// missing here; the gateway reports its other features itself.
    pub const fn built(self) -> bool {
        !matches!(self, ModuleId::AiGateway) || cfg!(feature = "ai-gateway")
    }

    const fn bit(self) -> u16 {
        1 << self as u16
    }

    /// The registry entry.
    pub const fn info(self) -> ModuleInfo {
        use Availability::*;
        use ModuleId::*;
        let id = self;
        macro_rules! module {
            ($title:expr, $description:expr, $availability:expr, $depends_on:expr, $feature:expr, $resources:expr, $navigation:expr, $planned:expr $(,)?) => {
                ModuleInfo {
                    id,
                    title: $title,
                    description: $description,
                    availability: $availability,
                    depends_on: $depends_on,
                    cargo_feature: $feature,
                    resources: $resources,
                    docs: "CONFIGURATION.md#modules",
                    navigation: $navigation,
                    planned: $planned,
                }
            };
        }
        match self {
            CoreProxy => module!(
                "Core reverse proxy",
                "Listeners, TLS and ACME certificates, host and path routing, forwarding, redirects, static files and PHP, compression, browser cache policies, TCP and TLS passthrough, IP and country filters, rate and connection limits, error pages.",
                Required,
                &[],
                None,
                "One accept loop per listener, pooled upstream connections, one ACME task while certificates are ordered.",
                &[page!("/overview"), page!("/traffic"), page!("/config")],
                None,
            ),
            LoadBalancing => module!(
                "Load balancing",
                "Several targets per upstream with round robin, least connections or consistent hashing, active health checks, passive health (circuit breaker) and fallback upstreams.",
                Optional,
                &[],
                None,
                "One task per target with an active health check, each check on a connection of its own; passive health is a counter per target.",
                &[NavHint {
                    path: "/config/upstreams",
                    fields: &["balancing", "health_check", "passive_health", "fallback"],
                }],
                None,
            ),
            HttpCache => module!(
                "HTTP cache",
                "Response cache in memory with an optional disk tier: stale-while-revalidate, stale-if-error, request coalescing, purges by tag, host and path, WordPress and WooCommerce presets, warm-up.",
                Optional,
                &[],
                Some("cache"),
                "Memory up to cache.memory_bytes, a directory up to cache.disk.max_bytes, a refresh worker and a warm-up scheduler.",
                &[
                    page!("/cache"),
                    NavHint {
                        path: "/config/routes",
                        fields: &["middlewares.cache"],
                    },
                    NavHint {
                        path: "/config/settings",
                        fields: &["cache"],
                    },
                ],
                None,
            ),
            ApiGateway => module!(
                "API Gateway",
                "Consumers with API keys (hashed, scoped, expiring, rotatable) and JWT authentication against issuers' JWKS, per route with required scopes. OAuth 2.0/OIDC flows, quotas, per-consumer limits and API analytics follow in later releases.",
                Optional,
                // Not `advanced_auth`: documents that disable it today would
                // then have to disable this module too (ADR G0011).
                &[],
                Some("api-gateway"),
                "A table of consumers and key digests in memory; per JWT provider one refresh task, one TLS client and at most 64 cached public keys.",
                &[
                    page!("/api-gateway"),
                    NavHint {
                        path: "/config/routes",
                        fields: &["middlewares.api_key", "middlewares.jwt"],
                    },
                ],
                None,
            ),
            Waf => module!(
                "Web application firewall",
                "OWASP CRS through Ployrix's Coraza engine as an optional hop: routes with a waf policy go through the WAF container, which inspects and forwards to the route's upstream; detection or blocking, paranoia, anomaly threshold, application profile and typed exclusions. The gateway itself does no inspection.",
                Optional,
                // The hop is an upstream with a health check and, when it
                // fails open, a fallback.
                &[LoadBalancing],
                None,
                "Nothing in the gateway but one health-checked upstream per protected upstream and fail mode; the WAF is its own container (Coraza + CRS, about 100-300 MiB), configured by the admin process.",
                &[
                    page!("/security/waf"),
                    NavHint {
                        path: "/config/routes",
                        fields: &["waf"],
                    },
                    NavHint {
                        path: "/config/settings",
                        fields: &["waf"],
                    },
                ],
                None,
            ),
            AdvancedAuth => module!(
                "Authentication",
                "Basic authentication (bcrypt, verified off the request workers), forward auth (an external sign-in service such as Authelia or Authentik) and the login guard (brute-force protection on login paths and basic auth).",
                Optional,
                &[],
                None,
                "bcrypt verifications on the blocking pool; login-guard counters per route and client, bounded.",
                &[NavHint {
                    path: "/config/routes",
                    fields: &[
                        "middlewares.basic_auth",
                        "middlewares.forward_auth",
                        "middlewares.login_guard",
                    ],
                }],
                None,
            ),
            AiGateway => module!(
                "AI Gateway",
                "One OpenAI-compatible endpoint (chat completions, embeddings, models) for OpenAI, Anthropic, Gemini, Ollama and OpenAI-compatible providers: model routing with weights and fallbacks, token accounting, budgets with reservations, cost estimates.",
                Optional,
                // Callers are API Gateway consumers; budgets name them.
                &[ApiGateway],
                Some("ai-gateway"),
                "Per provider a semaphore and one outbound connection per call in flight; spend counters per budget; analytics series up to ai_gateway.limits.max_series (about 5 KiB each).",
                &[page!("/ai-gateway")],
                None,
            ),
            McpGateway => module!(
                "MCP Gateway",
                "Model Context Protocol servers behind one gateway with per-tool access control.",
                Planned,
                &[AdvancedAuth],
                None,
                "Not built yet.",
                &[page!("/mcp")],
                Some(LATER),
            ),
            ServiceDiscovery => module!(
                "Service discovery",
                "Targets by host name (resolved by the control path, never per request) and routes from Docker labels, Swarm, Consul, Nomad or the Kubernetes Gateway API.",
                Optional,
                &[LoadBalancing],
                None,
                "One re-resolving task while the document has target names; one watcher per label source started with --docker, --consul, --nomad or --kubernetes-controller.",
                &[
                    NavHint {
                        path: "/config/upstreams",
                        fields: &["targets.address"],
                    },
                    NavHint {
                        path: "/config/settings",
                        fields: &["resolver"],
                    },
                ],
                None,
            ),
            Cluster => module!(
                "Several nodes",
                "ACME HTTP-01 challenges asked of peer nodes and issued certificates exported for a control plane to copy.",
                Optional,
                &[],
                None,
                "Nothing until a challenge this node does not know arrives (one short request per peer); the export endpoint reads certificate files on demand.",
                &[
                    page!("/cluster"),
                    NavHint {
                        path: "/config/settings",
                        fields: &["cluster"],
                    },
                ],
                None,
            ),
            Observability => module!(
                "Observability",
                "Prometheus exposition on /metrics, the access log file and OpenTelemetry traces. The counters behind /status and /upstreams are part of the core.",
                Optional,
                &[],
                None,
                "An access log writer with --access-log-file; an OTLP exporter thread and client with --otlp-endpoint (feature otel).",
                &[page!("/observability")],
                None,
            ),
            RequestDebugging => module!(
                "Request debugging",
                "Request inspector: route-match explanation, middleware decisions, upstream choice and timings per request, in expiring sessions.",
                Planned,
                &[Observability],
                None,
                "Not built yet.",
                &[page!("/observability/requests")],
                Some(LATER),
            ),
            Admin => module!(
                "Administration",
                "The admin API (status, configuration, readback) and, as a separate process, the panel with accounts, MFA, roles, audit and versions.",
                Required,
                &[],
                None,
                "The admin API listener(s); the panel is its own process.",
                &[page!("/security"), page!("/settings")],
                None,
            ),
        }
    }
}

impl std::fmt::Display for ModuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of modules, one bit each: copying and testing it is a register
/// operation, so a per-request check is a plain field read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModuleSet(u16);

impl ModuleSet {
    pub const EMPTY: ModuleSet = ModuleSet(0);

    /// Every module enabled by default: required and optional ones.
    pub const fn defaults() -> Self {
        let mut s = 0u16;
        let mut i = 0;
        while i < ModuleId::ALL.len() {
            let m = ModuleId::ALL[i];
            if !matches!(m.info().availability, Availability::Planned) {
                s |= m.bit();
            }
            i += 1;
        }
        ModuleSet(s)
    }

    #[inline]
    pub const fn contains(self, m: ModuleId) -> bool {
        self.0 & m.bit() != 0
    }

    pub const fn with(self, m: ModuleId) -> Self {
        ModuleSet(self.0 | m.bit())
    }

    pub const fn without(self, m: ModuleId) -> Self {
        ModuleSet(self.0 & !m.bit())
    }

    pub fn iter(self) -> impl Iterator<Item = ModuleId> {
        ModuleId::ALL.into_iter().filter(move |m| self.contains(*m))
    }
}

/// The document's `modules` section: switches by module name. A module
/// that is not listed keeps its default (on, unless planned).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Modules(pub BTreeMap<String, ModuleSwitch>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModuleSwitch {
    pub enabled: bool,
}

impl Modules {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `m` is on with these switches (see
    /// [`GatewayConfig::module_enabled`]).
    pub fn effective(&self, m: ModuleId) -> bool {
        match m.info().availability {
            Availability::Required => true,
            Availability::Planned => false,
            Availability::Optional => match self.0.get(m.name()) {
                Some(s) => s.enabled,
                None => m.info().depends_on.iter().all(|d| self.effective(*d)),
            },
        }
    }

    /// Sets a switch; a switch equal to the default is removed, so a
    /// document says only what differs.
    pub fn set(&mut self, m: ModuleId, enabled: bool) {
        self.0.remove(m.name());
        if enabled == self.effective(m) {
            self.0.remove(m.name());
        } else {
            self.0.insert(m.name().to_owned(), ModuleSwitch { enabled });
        }
    }
}

/// A part of a document that needs a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleUse {
    /// Field path in the document (`routes[3].middlewares.cache`).
    pub path: String,
    /// What it is, for people (`route 'blog'`).
    pub what: String,
}

/// More entries than any valid `modules` section can have.
/// What a planned module's text says about when it comes. Module texts
/// are shown to users (panel, `/modules`, validation messages): they name
/// no internal planning documents.
pub const LATER: &str = "a later release";

const MAX_MODULE_ENTRIES: usize = 32;
/// Users named in one error; the rest are counted.
const MAX_USERS_NAMED: usize = 10;

impl GatewayConfig {
    /// Whether the document has `m` on (planned modules never are, required
    /// ones always are). An optional module the document does not switch
    /// follows its dependencies: it is off while one of them is off, so a
    /// document that disables `api_gateway` need not also name
    /// `ai_gateway`. Switched on explicitly, it is on (and validation then
    /// names the missing dependency).
    pub fn module_enabled(&self, m: ModuleId) -> bool {
        match m.info().availability {
            Availability::Required => true,
            Availability::Planned => false,
            Availability::Optional => self.modules.effective(m),
        }
    }

    /// The modules the document has on.
    pub fn enabled_modules(&self) -> ModuleSet {
        ModuleId::ALL
            .into_iter()
            .filter(|m| self.module_enabled(*m))
            .fold(ModuleSet::EMPTY, ModuleSet::with)
    }

    /// The parts of the document that need `m`, in document order.
    pub fn module_users(&self, m: ModuleId) -> Vec<ModuleUse> {
        let mut out = Vec::new();
        let mut push = |path: String, what: String| out.push(ModuleUse { path, what });
        match m {
            ModuleId::LoadBalancing => {
                for (i, u) in self.upstreams.iter().enumerate() {
                    let what = format!("upstream '{}'", u.id);
                    if u.targets.len() > 1 {
                        push(
                            format!("upstreams[{i}].targets"),
                            format!("{what}: {} targets", u.targets.len()),
                        );
                    }
                    if u.balancing != crate::Balancing::default() {
                        push(format!("upstreams[{i}].balancing"), what.clone());
                    }
                    if u.sticky.is_some() {
                        push(format!("upstreams[{i}].sticky"), what.clone());
                    }
                    if u.health_check.is_some() {
                        push(format!("upstreams[{i}].health_check"), what.clone());
                    }
                    if u.passive_health.is_some() {
                        push(format!("upstreams[{i}].passive_health"), what.clone());
                    }
                    if u.fallback.is_some() {
                        push(format!("upstreams[{i}].fallback"), what);
                    }
                }
            }
            ModuleId::HttpCache => {
                if self.cache.is_some() {
                    push("cache".into(), "the cache settings".into());
                }
                for (i, r) in self.routes.iter().enumerate() {
                    if r.middlewares.cache.is_some() {
                        push(
                            format!("routes[{i}].middlewares.cache"),
                            format!("route '{}'", r.id),
                        );
                    }
                }
            }
            ModuleId::AdvancedAuth => {
                for (i, r) in self.routes.iter().enumerate() {
                    if !r.middlewares.basic_auth.is_empty() {
                        push(
                            format!("routes[{i}].middlewares.basic_auth"),
                            format!("route '{}'", r.id),
                        );
                    }
                    if r.middlewares.forward_auth.is_some() {
                        push(
                            format!("routes[{i}].middlewares.forward_auth"),
                            format!("route '{}'", r.id),
                        );
                    }
                    if r.middlewares.login_guard.is_some() {
                        push(
                            format!("routes[{i}].middlewares.login_guard"),
                            format!("route '{}'", r.id),
                        );
                    }
                }
            }
            ModuleId::ServiceDiscovery => {
                if let Some(w) = &self.waf
                    && let Some((host, port)) = w.address.dns_name()
                {
                    push(
                        "waf.address".into(),
                        format!("the web application firewall: name {host}:{port}"),
                    );
                }
                for (i, u) in self.upstreams.iter().enumerate() {
                    for (j, t) in u.targets.iter().enumerate() {
                        if let Some((host, port)) = t.address.dns_name() {
                            push(
                                format!("upstreams[{i}].targets[{j}].address"),
                                format!("upstream '{}': name {host}:{port}", u.id),
                            );
                        }
                    }
                }
            }
            ModuleId::Cluster => {
                if self.cluster.is_some() {
                    push("cluster".into(), "the cluster settings".into());
                }
            }
            ModuleId::ApiGateway => {
                if let Some(a) = &self.api_gateway {
                    push("api_gateway".into(), {
                        let mut what = format!(
                            "{} consumers, {} JWT providers",
                            a.consumers.len(),
                            a.jwt_providers.len()
                        );
                        for (n, name) in [
                            (a.introspection_providers.len(), "introspection providers"),
                            (a.oidc_clients.len(), "OIDC clients"),
                            (a.ldap_directories.len(), "LDAP directories"),
                        ] {
                            if n > 0 {
                                what.push_str(&format!(", {n} {name}"));
                            }
                        }
                        what
                    });
                }
                for (i, r) in self.routes.iter().enumerate() {
                    let m = &r.middlewares;
                    for (set, f) in [
                        (m.api_key.is_some(), "api_key"),
                        (m.jwt.is_some(), "jwt"),
                        (m.introspection.is_some(), "introspection"),
                        (m.oidc.is_some(), "oidc"),
                        (m.ldap.is_some(), "ldap"),
                        (m.quota.is_some(), "quota"),
                        (
                            m.rate_limit.is_some_and(|r| !r.key.is_ip()),
                            "rate_limit.key",
                        ),
                    ] {
                        if set {
                            push(
                                format!("routes[{i}].middlewares.{f}"),
                                format!("route '{}'", r.id),
                            );
                        }
                    }
                }
            }
            ModuleId::AiGateway => {
                if let Some(a) = &self.ai_gateway {
                    push(
                        "ai_gateway".into(),
                        format!(
                            "{} providers, {} models, {} budgets",
                            a.providers.len(),
                            a.models.len(),
                            a.budgets.len()
                        ),
                    );
                }
                for (i, r) in self.routes.iter().enumerate() {
                    if matches!(r.action, crate::RouteAction::Ai(_)) {
                        push(format!("routes[{i}].action"), format!("route '{}'", r.id));
                    }
                }
            }
            ModuleId::Waf => {
                if self.waf.is_some() {
                    push(
                        "waf".into(),
                        "the web application firewall's address".into(),
                    );
                }
                for (i, r) in self.routes.iter().enumerate() {
                    if let Some(p) = &r.waf {
                        push(
                            format!("routes[{i}].waf"),
                            format!("route '{}' ({})", r.id, p.mode.as_str()),
                        );
                    }
                }
            }
            // Nothing in the document: the core and the admin API are
            // always there, observability is started by flags, the rest
            // has no settings yet.
            ModuleId::CoreProxy
            | ModuleId::Admin
            | ModuleId::Observability
            | ModuleId::McpGateway
            | ModuleId::RequestDebugging => {}
        }
        out
    }
}

/// The status a route answers with while its own action needs a module
/// this build lacks ([`GatewayConfig::leave_out_unbuilt`]).
pub const UNBUILT_ROUTE_STATUS: u16 = 503;

/// The text such a route answers with.
pub const UNBUILT_ROUTE_BODY: &str = "this route needs a module that is not in this build\n";

impl GatewayConfig {
    /// Takes out of the document what needs a module this build lacks and
    /// returns those parts, with their paths in the document as it was:
    /// the `ai_gateway` section, the action of every `ai` route, and the
    /// module's switch when it is on. Everything else stays. For a
    /// document that is already stored, so that the sites it also holds
    /// keep serving after an upgrade to a build without the module; the
    /// caller reports what was left out and does not write the result back
    /// over the stored document.
    ///
    /// A listener whose `trusted_proxies` trust every peer or most of them
    /// (one wide range, or several that cover as much as a `/4` together)
    /// without `trust_all_peers` (refused for new writes) is served
    /// trusting no proxy at all: its `trusted_proxies` are cleared, and
    /// so is `proxy_protocol` (a PROXY header is then never read, so a
    /// connection that starts with one fails). Every client address is
    /// the peer's own; trusting those ranges would let anyone who
    /// connects name any client address and pass address rules.
    ///
    /// A route whose action is left out stays where it is and answers
    /// [`UNBUILT_ROUTE_STATUS`] with [`UNBUILT_ROUTE_BODY`]
    /// ([`Route::answer_unavailable`]): its matchers and access rules stay,
    /// so its requests neither fall through to a broader route nor reach
    /// clients its rules refused before.
    ///
    /// [`Route::answer_unavailable`]: crate::Route::answer_unavailable
    pub fn leave_out_unbuilt(&mut self) -> Vec<ModuleUse> {
        self.take_out_unbuilt(Some(UNBUILT_ROUTE_BODY))
    }

    /// Removes for good the parts of the document that need a module this
    /// build lacks, and returns them: what [`Self::leave_out_unbuilt`]
    /// leaves out, except that a route whose action needs the module
    /// answers [`UNBUILT_ROUTE_STATUS`] with no body. The route is not
    /// deleted: its requests would then go to a broader route of the same
    /// host, or to another tenant's catch-all; deleting it is the
    /// operator's own step. For the operator's explicit request to drop
    /// those parts from the configuration (listener `trusted_proxies` that
    /// trust nearly everyone go too); the result is an ordinary document
    /// every build accepts as a new write.
    pub fn remove_unbuilt(&mut self) -> Vec<ModuleUse> {
        self.take_out_unbuilt(None)
    }

    fn take_out_unbuilt(&mut self, body: Option<&str>) -> Vec<ModuleUse> {
        let mut out = Vec::new();
        for m in ModuleId::ALL {
            if m.built() {
                continue;
            }
            out.extend(self.module_users(m));
            if self.modules.0.get(m.name()).is_some_and(|s| s.enabled) {
                out.push(ModuleUse {
                    path: format!("modules.{}.enabled", m.name()),
                    what: "the module's switch".into(),
                });
                self.modules.0.remove(m.name());
            }
            // Only the AI Gateway can be missing from a build
            // ([`ModuleId::built`]).
            if m == ModuleId::AiGateway {
                self.ai_gateway = None;
                for r in &mut self.routes {
                    if matches!(r.action, crate::RouteAction::Ai(_)) {
                        r.answer_unavailable(body);
                    }
                }
            }
        }
        for (i, l) in self.listeners.iter_mut().enumerate() {
            if !crate::trusts_nearly_everyone_unsaid(l) {
                continue;
            }
            // Served from a stored document (`body` set), address allow
            // rules refuse; removed on the operator's request, the document
            // is an ordinary one and those rules see the peer's address.
            let after = if body.is_some() {
                "address rules on this listener refuse every request until trusted_proxies is corrected"
            } else {
                "once removed, address rules on this listener see the peer's own address (a balancer's, if one is in front): set the real proxy ranges in trusted_proxies before relying on them"
            };
            out.push(ModuleUse {
                path: format!("listeners[{i}].trusted_proxies"),
                what: format!(
                    "listener '{}': {} trust every peer or most of them without trust_all_peers, so no peer is trusted as a proxy (client addresses are the peers' own, forwarded headers are not believed); {after}",
                    l.name,
                    l.trusted_proxies.join(", ")
                ),
            });
            l.trusted_proxies.clear();
            // Served this way, the peer (the balancer) is no client: an
            // allow rule it passes would let every relayed client through.
            l.client_address_unknown = body.is_some();
            if l.proxy_protocol {
                out.push(ModuleUse {
                    path: format!("listeners[{i}].proxy_protocol"),
                    what: format!(
                        "listener '{}': PROXY headers are not read, so connections that send one fail",
                        l.name
                    ),
                });
                l.proxy_protocol = false;
            }
        }
        out
    }
}

impl crate::Route {
    /// Turns the route into one that answers [`UNBUILT_ROUTE_STATUS`]
    /// (with `body`, if any) to every request that passes its access
    /// rules. Id, tenant, listeners, hosts and every matcher stay, and so
    /// do the middlewares a `respond` route may carry: `ip_allowlist`,
    /// `countries`, `asn`, `rate_limit` by address, `login_guard`,
    /// `redirect`, `basic_auth`, headers, security headers, error pages, `order` and
    /// `disabled`. A client those refused before is refused the same way.
    ///
    /// API authentication (`api_key`, `jwt`, `introspection`, `oidc`, `ldap`),
    /// `forward_auth` (its service may be gone too) and
    /// what depends on it (`quota`, a rate limit by consumer or key) go,
    /// as do `cache`, `browser_cache`, `compress`, the firewall policy,
    /// limits, retries and the mirror: a `respond` route cannot carry
    /// them. So a route that was guarded only by API keys answers 503 to
    /// everyone who passes the rules that remain; that answer serves no
    /// content.
    pub fn answer_unavailable(&mut self, body: Option<&str>) {
        self.action = crate::RouteAction::Respond {
            status: UNBUILT_ROUTE_STATUS,
            body: body.map(str::to_owned),
        };
        let m = &mut self.middlewares;
        m.api_key = None;
        m.jwt = None;
        m.introspection = None;
        m.oidc = None;
        m.ldap = None;
        m.forward_auth = None;
        m.quota = None;
        m.cache = None;
        m.browser_cache = None;
        m.compress = false;
        if m.rate_limit.is_some_and(|r| !r.key.is_ip()) {
            m.rate_limit = None;
        }
        let set: Vec<crate::MiddlewareKind> = crate::MiddlewareKind::ALL
            .into_iter()
            .filter(|k| m.has(*k))
            .collect();
        m.order.retain(|s| set.contains(&s.kind()));
        m.disabled.retain(|k| set.contains(k));
        self.waf = None;
        self.limits = None;
        self.retry = None;
        self.mirror = None;
    }
}

/// `"a, b (route 'x') and 3 more"` for an error message.
pub fn describe_users(users: &[ModuleUse]) -> String {
    let mut s = users
        .iter()
        .take(MAX_USERS_NAMED)
        .map(|u| format!("{} ({})", u.path, u.what))
        .collect::<Vec<_>>()
        .join(", ");
    if users.len() > MAX_USERS_NAMED {
        s.push_str(&format!(" and {} more", users.len() - MAX_USERS_NAMED));
    }
    s
}

impl crate::Validator {
    pub(crate) fn modules(&mut self, c: &GatewayConfig) {
        if c.modules.0.len() > MAX_MODULE_ENTRIES {
            self.err(
                "modules",
                format!(
                    "{} entries; there are only {} modules",
                    c.modules.0.len(),
                    ModuleId::ALL.len()
                ),
            );
            return;
        }
        for (name, switch) in &c.modules.0 {
            let Some(m) = ModuleId::parse(name) else {
                let shown: String = name.chars().take(64).collect();
                self.err(
                    "modules",
                    format!(
                        "unknown module '{}'; known modules: {}",
                        shown.escape_debug(),
                        ModuleId::ALL.map(ModuleId::name).join(", ")
                    ),
                );
                continue;
            };
            let p = format!("modules.{name}.enabled");
            if switch.enabled && !m.built() {
                self.err(p, AI_GATEWAY_NOT_BUILT);
                continue;
            }
            match (m.info().availability, switch.enabled) {
                (Availability::Required, false) => {
                    self.err(p, format!("{m} is required and cannot be disabled"));
                }
                (Availability::Planned, true) => self.err(
                    p,
                    format!(
                        "{m} is not available in this version (planned for {})",
                        m.info().planned.unwrap_or(LATER)
                    ),
                ),
                _ => {}
            }
        }
        let on = c.enabled_modules();
        for m in ModuleId::ALL {
            // Not in this build: one message at each place that uses it,
            // whatever the switch says.
            if !m.built() {
                for u in c.module_users(m) {
                    self.err(u.path, AI_GATEWAY_NOT_BUILT);
                }
                continue;
            }
            if on.contains(m) {
                for d in m.info().depends_on {
                    if !on.contains(*d) {
                        self.err(
                            format!("modules.{}", d.name()),
                            format!("{m} needs {d}: disable {m} too, or keep {d} enabled"),
                        );
                    }
                }
            } else if m.info().availability == Availability::Optional {
                let users = c.module_users(m);
                if !users.is_empty() {
                    self.err(
                        format!("modules.{m}"),
                        format!(
                            "{m} is disabled but the configuration uses it: {}; remove these settings or enable the module",
                            describe_users(&users)
                        ),
                    );
                }
            }
        }
    }
}
