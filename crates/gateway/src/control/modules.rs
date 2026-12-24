//! Capability modules at run time: whether this build has each module,
//! whether the live document has it on, what uses it, its health and what
//! it runs now (`GET /modules`).
//!
//! The registry itself (names, dependencies, validation) is the config
//! crate's ([`ployrix_gateway_config::modules`]); this adds what only the
//! running process knows.

use super::{ApplyError, Gateway};
use ployrix_gateway_config::modules::{Availability, ModuleInfo, ModuleUse, describe_users};
use ployrix_gateway_config::{ConfigError, GatewayConfig, ModuleId, ValidationErrors};
use serde::Serialize;

/// Users listed per module in a report; the rest are counted.
const MAX_USERS_LISTED: usize = 50;
/// Longest problem text quoted in a health detail.
const MAX_DETAIL: usize = 300;

/// `GET /modules`.
#[derive(Debug, Clone, Serialize)]
pub struct ModulesReport {
    /// The gateway's version (every module ships with it).
    pub version: &'static str,
    pub generation: u64,
    pub revision: Option<String>,
    pub modules: Vec<ModuleReport>,
    /// Parts of the stored last known good document that are not served
    /// because this build lacks their module (at most 50). The module's
    /// health is `degraded` while this is not empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<ModuleUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_out_total: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleReport {
    #[serde(flatten)]
    pub info: ModuleInfo,
    pub version: &'static str,
    /// This build has the module's code (its cargo feature, if any).
    pub compiled: bool,
    /// The live document has the module on (always for required ones).
    pub enabled: bool,
    pub state: ModuleState,
    pub health: ModuleHealth,
    /// Parts of the live document that use the module (at most 50).
    pub used_by: Vec<ModuleUse>,
    pub used_by_total: usize,
    /// Flags of this process that run the module; it cannot be disabled
    /// while they are given.
    pub process_users: Vec<&'static str>,
    /// Enabled modules that need this one.
    pub required_by: Vec<ModuleId>,
    /// What the module runs in this process now.
    pub runtime: Footprint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    Enabled,
    Disabled,
    /// Not in this version.
    Planned,
    /// The document has it on, but this build lacks its cargo feature.
    NotCompiled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleHealth {
    /// `ok`, `idle` (enabled, nothing uses it), `degraded`, `disabled` or
    /// `unavailable`.
    pub status: &'static str,
    pub detail: String,
}

impl ModuleHealth {
    fn new(status: &'static str, detail: impl Into<String>) -> Self {
        let mut detail: String = detail.into();
        if detail.len() > MAX_DETAIL {
            let mut end = MAX_DETAIL;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
            detail.push('…');
        }
        Self { status, detail }
    }
}

/// Tasks, clients and storage a module holds now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Footprint {
    pub tasks: usize,
    pub clients: usize,
    pub storage: Vec<String>,
}

impl Footprint {
    pub fn is_empty(&self) -> bool {
        self.tasks == 0 && self.clients == 0 && self.storage.is_empty()
    }
}

// The configuration crate accepts documents that use the AI Gateway
// exactly when this crate can run them. Its feature is turned on by this
// crate's `ai-gateway` feature; turned on from elsewhere alone (the
// admin's feature without this one) it would let documents through that
// this gateway then refuses at apply.
const _: () = assert!(
    cfg!(feature = "ai-gateway") == ModuleId::AiGateway.built(),
    "the AI gateway is enabled for the configuration but not for the gateway: build with --features ployrix-gateway/ai-gateway (alone, or together with ployrix-gateway-admin/ai-gateway)"
);

/// Whether this build has the module's code.
// The arms are cargo features: with some features off they read like
// `matches!`, which would hide what each arm depends on.
#[allow(clippy::match_like_matches_macro)]
pub fn compiled(m: ModuleId) -> bool {
    match m {
        ModuleId::HttpCache => cfg!(feature = "cache"),
        ModuleId::ApiGateway => cfg!(feature = "api-gateway"),
        ModuleId::AiGateway => cfg!(feature = "ai-gateway"),
        _ => true,
    }
}

impl Gateway {
    /// Refuses a document that disables a module this process runs because
    /// of its flags.
    pub(super) fn check_process_users(&self, cfg: &GatewayConfig) -> Result<(), ApplyError> {
        let errors: Vec<ConfigError> = self
            .process_conflicts(cfg)
            .into_iter()
            .map(|(m, flags)| ConfigError {
                path: format!("modules.{m}"),
                message: format!(
                    "{m} is disabled but this gateway runs it because of {}; restart the gateway without {} first",
                    flags.join(", "),
                    if flags.len() == 1 { "it" } else { "them" }
                ),
            })
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ApplyError::Invalid(ValidationErrors(errors)))
        }
    }

    /// The modules `cfg` disables although a flag of this process runs
    /// them, with those flags.
    pub fn process_conflicts(&self, cfg: &GatewayConfig) -> Vec<(ModuleId, Vec<&'static str>)> {
        ModuleId::ALL
            .into_iter()
            .filter(|m| !cfg.module_enabled(*m))
            .filter_map(|m| {
                let flags = self.process_users(m);
                (!flags.is_empty()).then_some((m, flags))
            })
            .collect()
    }

    /// Every module with its state, users, health and footprint.
    pub async fn modules(&self) -> ModulesReport {
        let st = self.control.lock().await;
        let snap = self.plane.snapshot.load_full();
        let cfg = &snap.config;
        let version = env!("CARGO_PKG_VERSION");
        let modules = ModuleId::ALL
            .into_iter()
            .map(|m| {
                let info = m.info();
                let enabled = cfg.module_enabled(m);
                let compiled = compiled(m);
                let users = cfg.module_users(m);
                let process_users = self.process_users(m);
                let state = match (info.availability, enabled, compiled) {
                    (Availability::Planned, _, _) => ModuleState::Planned,
                    (_, false, _) => ModuleState::Disabled,
                    (_, true, false) => ModuleState::NotCompiled,
                    (_, true, true) => ModuleState::Enabled,
                };
                let runtime = self.footprint(m, &st, &process_users);
                let health = match state {
                    // Louder than "not in this build": sites of the stored
                    // document are missing until the operator acts.
                    _ if !compiled && !st.left_out.is_empty() => ModuleHealth::new(
                        "degraded",
                        format!(
                            "the stored configuration uses {m}, which this build lacks (feature `{}`); not served: {}. Install a build with the feature, or apply a configuration without these parts",
                            info.cargo_feature.unwrap_or("?"),
                            describe_users(&st.left_out)
                        ),
                    ),
                    ModuleState::Planned => ModuleHealth::new(
                        "unavailable",
                        format!(
                            "not in this version (planned for {})",
                            info.planned.unwrap_or(ployrix_gateway_config::modules::LATER)
                        ),
                    ),
                    ModuleState::NotCompiled => ModuleHealth::new(
                        "unavailable",
                        format!(
                            "this build has no feature `{}`",
                            info.cargo_feature.unwrap_or("?")
                        ),
                    ),
                    ModuleState::Disabled => {
                        ModuleHealth::new("disabled", "disabled in the configuration")
                    }
                    ModuleState::Enabled => self.health(m, &st, &snap, &users, &process_users),
                };
                ModuleReport {
                    info,
                    version,
                    compiled,
                    enabled,
                    state,
                    health,
                    used_by_total: users.len(),
                    used_by: users.into_iter().take(MAX_USERS_LISTED).collect(),
                    process_users,
                    required_by: ModuleId::ALL
                        .into_iter()
                        .filter(|d| cfg.module_enabled(*d) && d.info().depends_on.contains(&m))
                        .collect(),
                    runtime,
                }
            })
            .collect();
        ModulesReport {
            version,
            generation: st.generation,
            revision: cfg.revision.clone(),
            modules,
            left_out: st.left_out.iter().take(MAX_USERS_LISTED).cloned().collect(),
            left_out_total: (!st.left_out.is_empty()).then_some(st.left_out.len()),
        }
    }

    /// What `m` holds now. Read from the handles themselves, so a module
    /// that is off reports nothing because nothing exists.
    fn footprint(
        &self,
        m: ModuleId,
        st: &super::ControlState,
        process_users: &[&'static str],
    ) -> Footprint {
        let mut f = Footprint::default();
        match m {
            ModuleId::CoreProxy => {
                f.tasks = st.listeners.len()
                    + usize::from(st.acme_task.as_ref().is_some_and(|t| !t.is_finished()));
                f.clients = st.clients.len();
            }
            ModuleId::LoadBalancing => {
                f.tasks = st.health.checker_tasks();
            }
            ModuleId::HttpCache => {
                #[cfg(feature = "cache")]
                {
                    if let Some(b) = self
                        .background
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                    {
                        f.tasks = b.running_tasks();
                    }
                    if let Some(c) = self.cache_handle() {
                        f.storage.push(format!("memory: {} bytes", c.bytes()));
                        if let Some(d) = c.disk_bytes() {
                            f.storage.push(format!("disk: {d} bytes"));
                        }
                    }
                }
            }
            ModuleId::ServiceDiscovery => {
                f.tasks = usize::from(st.refresher.as_ref().is_some_and(|t| !t.is_finished()))
                    + process_users.len();
                f.clients = process_users.len();
            }
            ModuleId::AdvancedAuth => {
                let n = self.guards.routes();
                if n > 0 {
                    f.storage
                        .push(format!("memory: login-guard counts for {n} routes"));
                }
            }
            ModuleId::Observability => {
                for flag in process_users {
                    match *flag {
                        "--otlp-endpoint" => {
                            f.tasks += 1;
                            f.clients += 1;
                        }
                        "--access-log-file" => f.storage.push("access log file".into()),
                        _ => {}
                    }
                }
            }
            ModuleId::Admin => f.tasks = process_users.len(),
            ModuleId::ApiGateway => {
                #[cfg(feature = "api-gateway")]
                {
                    let (tasks, providers, keys) = self.jwks.footprint();
                    let held = self.api_shared.footprint();
                    f.tasks = tasks
                        + usize::from(
                            self.quota_flusher
                                .lock()
                                .is_ok_and(|t| t.as_ref().is_some_and(|t| !t.is_finished())),
                        );
                    f.clients = providers + held.introspectors + held.directories;
                    if let Some(a) = &st.api {
                        let (consumers, api_keys) = a.consumers.counts();
                        let (series, tracked) = a.analytics.footprint();
                        f.storage.push(format!(
                            "memory: {consumers} consumers, {api_keys} API key digests, {keys} JWKS keys, \
                             {} quota counters, {series} analytics series ({tracked} consumers), \
                             {} introspection answers, {} OIDC sessions ({} clients), \
                             {} LDAP sign-ins ({} directories)",
                            a.quotas.len(),
                            held.answers,
                            held.sessions,
                            held.oidc_clients,
                            held.sign_ins,
                            held.directories
                        ));
                        if a.quota_settings.persist && self.state_dir.is_some() {
                            f.storage.push(format!(
                                "state directory: {}",
                                crate::api_gateway::quota::STATE_FILE
                            ));
                        }
                    }
                }
            }
            ModuleId::AiGateway =>
            {
                #[cfg(feature = "ai-gateway")]
                if let Some(a) = &st.ai {
                    f.tasks = usize::from(
                        self.ai_flusher
                            .lock()
                            .is_ok_and(|t| t.as_ref().is_some_and(|t| !t.is_finished())),
                    );
                    f.clients = a.provider_count();
                    f.storage.push(format!(
                        "memory: {} spend counters, {} usage series",
                        self.ai_shared.budgets.len(),
                        self.ai_shared.usage.len()
                    ));
                    if a.persist && self.state_dir.is_some() {
                        f.storage.push(format!(
                            "state directory: {}",
                            crate::ai_gateway::budget::STATE_FILE
                        ));
                    }
                }
            }
            ModuleId::Cluster
            | ModuleId::Waf
            | ModuleId::McpGateway
            | ModuleId::RequestDebugging => {}
        }
        f
    }

    fn health(
        &self,
        m: ModuleId,
        st: &super::ControlState,
        snap: &crate::snapshot::Snapshot,
        users: &[ModuleUse],
        process_users: &[&'static str],
    ) -> ModuleHealth {
        let ok = |detail: String| ModuleHealth::new("ok", detail);
        if m.info().availability == Availability::Optional
            && users.is_empty()
            && process_users.is_empty()
        {
            return ModuleHealth::new("idle", "enabled; nothing in the configuration uses it");
        }
        match m {
            ModuleId::CoreProxy => {
                if st.generation == 0 {
                    return ModuleHealth::new("idle", "no configuration applied yet");
                }
                let failing = self
                    .acme_status
                    .lock()
                    .map(|s| {
                        s.iter().find(|c| c.state == "failing").map(|c| {
                            format!(
                                "ACME certificate '{}' is failing: {}",
                                c.name,
                                c.last_error.as_deref().unwrap_or("")
                            )
                        })
                    })
                    .unwrap_or_default();
                match failing {
                    Some(d) => ModuleHealth::new("degraded", d),
                    None => ok(format!(
                        "{} listeners, {} routes",
                        st.listeners.len(),
                        snap.config.routes.len()
                    )),
                }
            }
            ModuleId::LoadBalancing => {
                let (targets, unhealthy) = st.health.target_counts();
                if unhealthy > 0 {
                    ModuleHealth::new(
                        "degraded",
                        format!("{unhealthy} of {targets} targets are unhealthy"),
                    )
                } else {
                    ok(format!("{targets} targets, all healthy"))
                }
            }
            ModuleId::HttpCache => {
                let disk_wanted = snap.config.cache.as_ref().is_some_and(|c| c.disk.is_some());
                #[cfg(feature = "cache")]
                let disk_open = snap
                    .cache
                    .as_ref()
                    .is_some_and(|c| c.disk_bytes().is_some());
                #[cfg(not(feature = "cache"))]
                let disk_open = false;
                if disk_wanted && !disk_open {
                    ModuleHealth::new("degraded", "the disk tier is unusable; memory only")
                } else {
                    ok(format!(
                        "{} routes cache",
                        users
                            .iter()
                            .filter(|u| u.path.starts_with("routes["))
                            .count()
                    ))
                }
            }
            ModuleId::ServiceDiscovery => {
                if let Some(p) = st.resolve_problems.first() {
                    return ModuleHealth::new("degraded", p.clone());
                }
                let reports = self.providers.lock().unwrap_or_else(|e| e.into_inner());
                for (name, r) in reports.iter() {
                    let error = r.get("last_error").and_then(serde_json::Value::as_str);
                    let connected = r.get("connected").and_then(serde_json::Value::as_bool);
                    if error.is_some() || connected == Some(false) {
                        return ModuleHealth::new(
                            "degraded",
                            format!("{name}: {}", error.unwrap_or("not connected")),
                        );
                    }
                }
                ok(format!(
                    "{} target names{}",
                    snap.config.target_names().len(),
                    if process_users.is_empty() {
                        String::new()
                    } else {
                        format!("; sources: {}", process_users.join(", "))
                    }
                ))
            }
            #[cfg(feature = "api-gateway")]
            ModuleId::ApiGateway => {
                let providers = self.jwks.statuses();
                if let Some(p) = providers.iter().find(|p| p.state != "ok") {
                    return ModuleHealth::new(
                        "degraded",
                        format!(
                            "JWT provider '{}' is {}{}",
                            p.id,
                            p.state,
                            p.last_error
                                .as_deref()
                                .map(|e| format!(": {e}"))
                                .unwrap_or_default()
                        ),
                    );
                }
                ok(format!(
                    "used by {}; {} JWT providers",
                    describe_users(users),
                    providers.len()
                ))
            }
            #[cfg(feature = "ai-gateway")]
            ModuleId::AiGateway => {
                let v = self.ai_shared.statuses();
                let list = v["providers"].as_array().cloned().unwrap_or_default();
                if let Some(p) = list.iter().find(|p| p["healthy"] == false) {
                    return ModuleHealth::new(
                        "degraded",
                        format!(
                            "AI provider '{}' is unhealthy{}",
                            p["id"].as_str().unwrap_or("?"),
                            p["last_error"]["error"]
                                .as_str()
                                .map(|e| format!(": {e}"))
                                .unwrap_or_default()
                        ),
                    );
                }
                ok(format!(
                    "used by {}; {} AI providers",
                    describe_users(users),
                    list.len()
                ))
            }
            ModuleId::Waf => {
                // The hop's upstreams (`<upstream>~waf`, `~waf-open`): the
                // health check on the WAF's health port decides.
                let hops: Vec<_> = snap
                    .upstreams
                    .values()
                    .filter(|u| u.id.ends_with("~waf") || u.id.ends_with("~waf-open"))
                    .collect();
                let protected = snap.config.waf_routes().count();
                if hops.iter().any(|u| {
                    u.balancer
                        .endpoints()
                        .iter()
                        .any(|e| !e.health.is_healthy())
                }) {
                    ModuleHealth::new(
                        "degraded",
                        "the WAF does not answer its health check: blocking routes answer 503, detecting and fail-open routes go to their applications uninspected",
                    )
                } else if protected == 0 {
                    ModuleHealth::new("idle", "no route has a waf policy with the mode on")
                } else {
                    ok(format!("{protected} routes go through the WAF"))
                }
            }
            ModuleId::Cluster => {
                let peers = snap
                    .config
                    .cluster
                    .as_ref()
                    .map_or(0, |c| c.challenge_peers.len());
                let limits = match self.usage_shared_since() {
                    Some(d) if d < std::time::Duration::from_secs(30) => {
                        "rate limits and quotas are counted together with the panel's other gateways"
                    }
                    Some(_) => {
                        "the panel stopped exchanging rate limit and quota counts: this gateway counts alone"
                    }
                    None => "rate limits and quotas are counted on this gateway alone",
                };
                ok(format!("{peers} challenge peers; {limits}"))
            }
            _ => ok(if users.is_empty() {
                format!("running for {}", process_users.join(", "))
            } else {
                format!("used by {}", describe_users(users))
            }),
        }
    }

    /// The live document has `m` on. For the admin API's module-owned
    /// endpoints; requests never call this.
    pub fn module_enabled(&self, m: ModuleId) -> bool {
        self.plane.snapshot.load().modules.contains(m)
    }
}
