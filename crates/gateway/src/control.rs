//! Applying configurations: validate, load, bind, persist, swap.
//!
//! Every fallible step runs before the swap. A document that fails any of
//! them leaves the live snapshot, listeners and health checks untouched, so
//! traffic is never interrupted by a bad configuration.

use crate::acme;
use crate::client::{ProxyClient, proxy_client};
use crate::health::HealthRegistry;
use crate::metrics::Metrics;
use crate::resolve::{self, Lookup, Resolved};
use crate::server::{BoundListener, ConnTracker, DataPlane, RunningListener, start};
use crate::snapshot::Snapshot;
use crate::tls::{self, CertError, CertStore};
use crate::upstream_tls::certificate_files;
use arc_swap::ArcSwap;
use ployrix_gateway_config::modules::ModuleUse;
use ployrix_gateway_config::{GatewayConfig, Listener, ModuleId, ValidationErrors};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;

mod modules;
pub use modules::{Footprint, ModuleHealth, ModuleReport, ModuleState, ModulesReport};

const LKG_FILE: &str = "last-known-good.json";
/// Sequence and digest of the last pushed document ([`Pushed`]).
const PUSHED_FILE: &str = "pushed.json";
#[cfg(feature = "acme")]
const ACME_ACCOUNT_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(feature = "acme")]
const ACME_ORDER_TIMEOUT: Duration = Duration::from_secs(600);

/// What to do about an address that cannot be listened on, to go after the
/// system's own words for it.
pub fn why_not_bound(e: &std::io::Error, address: SocketAddr) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => {
            ": another program has this port (`ss -ltnp` or `lsof -i` shows which)"
        }
        std::io::ErrorKind::PermissionDenied if address.port() < 1024 => {
            ": ports below 1024 need root or CAP_NET_BIND_SERVICE (Docker: --cap-add NET_BIND_SERVICE)"
        }
        std::io::ErrorKind::AddrNotAvailable => ": this machine does not have that address",
        _ => "",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{0}")]
    Invalid(ValidationErrors),
    #[error("{0}")]
    Certificate(#[from] CertError),
    #[error("listener '{name}' cannot bind {address}: {source}{}", why_not_bound(.source, *.address))]
    Bind {
        name: String,
        address: SocketAddr,
        source: std::io::Error,
    },
    #[error("listener '{name}': TLS setup failed: {source}")]
    Tls { name: String, source: rustls::Error },
    #[error("cannot save the last known good configuration: {0}")]
    Persist(std::io::Error),
    /// The caller named the generation it based its document on and the
    /// gateway runs another one: someone applied in between.
    #[error(
        "the running configuration changed since you read it (generation {current}, expected {expected}); read it again and re-apply"
    )]
    Stale { expected: u64, current: u64 },
    /// A management controller pushed a document older than the one this
    /// gateway runs (a delayed or replayed push, or a second writer).
    #[error(
        "configuration sequence {given} is older than the running one ({current}); a newer version was already applied"
    )]
    StaleSequence { given: u64, current: u64 },
    /// A management controller pushed another document under the sequence
    /// this gateway already runs: a second writer (an older copy of the
    /// panel, say). The same document again is a re-push and allowed.
    #[error(
        "configuration sequence {sequence} is already applied here with another document; a second controller may be writing to this gateway"
    )]
    ConflictingSequence { sequence: u64 },
    /// Something the apply must wait for (the content folder) stayed busy;
    /// nothing was changed and the caller may try again.
    #[error("{0}; nothing was applied, try again")]
    Busy(String),
}

/// How long an apply waits for the content folder (a release being
/// staged, committed or deleted) before it answers [`ApplyError::Busy`].
const CONTENT_HOLD_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// What the management controller said about the document it pushed:
/// its place in the controller's monotonic version order and the SHA-256
/// of the bytes sent. Kept in the state directory, so a restarted gateway
/// still refuses older pushes and reports what it runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Pushed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// `sha256:<hex>` of the document bytes as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl ApplyError {
    /// Field-level problems for API callers.
    pub fn details(&self) -> Vec<ployrix_gateway_config::ConfigError> {
        match self {
            Self::Invalid(v) => v.0.clone(),
            other => vec![ployrix_gateway_config::ConfigError {
                path: String::new(),
                message: other.to_string(),
            }],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Applied {
    pub generation: u64,
    pub revision: Option<String>,
    /// Settings that only take effect after a restart.
    pub notices: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// This node's name (`--node-id`), for aggregating several nodes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub generation: u64,
    pub revision: Option<String>,
    pub applied_at_unix: Option<u64>,
    pub last_rejected: Option<Rejection>,
    /// The controller's sequence of the running document (or the highest
    /// one this gateway took, after a local reload).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// `sha256:<hex>` of the running document as pushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    /// The content folder (`--content-dir`), when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_dir: Option<PathBuf>,
    pub listeners: Vec<ListenerStatus>,
    pub routes: usize,
    pub certificates: usize,
    /// Certificates managed through ACME.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acme: Vec<acme::AcmeStatus>,
    pub upstreams: Vec<UpstreamStatus>,
    pub open_connections: usize,
    /// Bytes the response cache holds, when one is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheStatus>,
    /// Certificates whose changed files were refused: the previous
    /// certificate is still served.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub certificate_problems: Vec<crate::cert_watch::CertFileProblem>,
    /// Folders of sites that cannot be opened: their visitors are answered
    /// with 404, or 503 where storage does not answer.
    #[cfg(feature = "hosting")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub folder_problems: Vec<crate::folders::FolderProblem>,
    /// Parts of the stored last known good document that are not served
    /// because this build lacks their module (at most 50; see
    /// [`Gateway::apply_stored`]). Empty again after the next applied
    /// document.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<ModuleUse>,
    /// How many parts were left out in all.
    #[serde(skip_serializing_if = "is_zero")]
    pub left_out_total: usize,
}

/// Runs what can take seconds (as building many expressions does) while the
/// runtime's other tasks go on, new connections among them.
fn beside_the_rest<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// The files and folders that `cfg` names and that applying it reads, those
/// aside that may be left out (block lists) last.
fn files_named_by(cfg: &GatewayConfig) -> Vec<PathBuf> {
    let certificates = certificate_files(cfg);
    let pairs = certificates
        .iter()
        .flat_map(|c| [&c.cert_path, &c.key_path]);
    let errors = cfg
        .routes
        .iter()
        .filter_map(|r| r.middlewares.errors.as_ref()?.dir.as_ref());
    let databases = cfg.geoip.iter().flat_map(|g| {
        let asn = g.asn_database.as_ref().filter(|_| cfg.uses_asns());
        g.database.iter().chain(asn)
    });
    let mut files: Vec<_> = pairs.chain(errors).chain(databases).cloned().collect();
    files.sort_unstable();
    files.dedup();
    if let Some(b) = &cfg.blocklist {
        use ployrix_gateway_config::blocklist::Source;
        files.extend(b.sources.iter().filter_map(|s| match Source::parse(s) {
            Ok(Source::File(path)) => Some(path),
            _ => None,
        }));
    }
    files
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Entries of [`Status::left_out`] listed; the rest are counted.
const MAX_LEFT_OUT_LISTED: usize = 50;

/// A document read from the state directory, with the parts that were
/// left out because this build lacks their module.
#[derive(Debug, Clone)]
pub struct StoredConfig {
    pub config: GatewayConfig,
    pub left_out: Vec<ModuleUse>,
}

/// An ACME certificate with its private key (admin API, bearer token).
#[cfg(feature = "acme")]
#[derive(Clone, Serialize)]
pub struct AcmeExport {
    pub name: String,
    pub hosts: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub not_after_unix: Option<u64>,
}

#[cfg(feature = "acme")]
impl Drop for AcmeExport {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key_pem);
    }
}

#[cfg(feature = "acme")]
impl std::fmt::Debug for AcmeExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeExport")
            .field("name", &self.name)
            .field("hosts", &self.hosts)
            .field("not_after_unix", &self.not_after_unix)
            .field("key_pem", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStatus {
    pub memory_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<u64>,
    /// Results per (tenant, host), by host; at most 4096 hosts, the rest
    /// together as tenant `""`, host `(other)`.
    pub hosts: Vec<HostCacheStats>,
}

/// What the cache did for one host's requests since start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostCacheStats {
    pub tenant: String,
    pub host: String,
    pub hit: u64,
    /// Hits in the private tier (logged-in visitors' pages).
    pub private_hit: u64,
    pub stale: u64,
    pub revalidated: u64,
    pub miss: u64,
    pub bypass: u64,
    /// Pages the gateway fetched itself (warm-up).
    pub warmed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Rejection {
    pub at_unix: u64,
    pub revision: Option<String>,
    pub errors: Vec<ployrix_gateway_config::ConfigError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListenerStatus {
    pub name: String,
    pub address: SocketAddr,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStatus {
    pub id: String,
    pub targets: Vec<TargetStatus>,
}

/// Readback of one upstream: which concrete targets serve it now, under
/// which document.
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamReadback {
    pub generation: u64,
    pub revision: Option<String>,
    #[serde(flatten)]
    pub upstream: UpstreamStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetStatus {
    pub address: crate::endpoint::EndpointAddr,
    /// The target name this address was resolved from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `false` only when the active health check failed. A target of an
    /// upstream without a health check is `true` here although nothing
    /// checked it: read `health`.
    pub healthy: bool,
    /// What is known about the target: `healthy` (the health check
    /// passes), `unhealthy` (it fails), `failing` (requests to it failed
    /// and the passive breaker holds it out for now) or `unchecked` (no
    /// health check and no failures seen).
    pub health: &'static str,
    /// Answers for this target since it joined the configuration, by
    /// status class.
    pub responses: ResponseCounts,
    /// Why the last active health check failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_error: Option<String>,
    /// How long it recently took to answer; absent when nothing was
    /// measured in the last half minute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers_in_ms: Option<u32>,
    /// It has just joined or come back and gets a growing part of its
    /// share.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub starting: bool,
}

/// Answers by status class.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ResponseCounts {
    #[serde(rename = "1xx")]
    pub informational: u64,
    #[serde(rename = "2xx")]
    pub success: u64,
    #[serde(rename = "3xx")]
    pub redirect: u64,
    #[serde(rename = "4xx")]
    pub client_error: u64,
    #[serde(rename = "5xx")]
    pub server_error: u64,
}

impl From<[u64; 5]> for ResponseCounts {
    fn from(c: [u64; 5]) -> Self {
        Self {
            informational: c[0],
            success: c[1],
            redirect: c[2],
            client_error: c[3],
            server_error: c[4],
        }
    }
}

#[derive(Debug)]
struct ControlState {
    health: HealthRegistry,
    listeners: HashMap<String, RunningListener>,
    /// By connect timeout, whether the client speaks HTTP/2 and the
    /// address of its TLS side, which each client holds.
    clients: HashMap<(Duration, bool, Option<usize>), ProxyClient>,
    /// The TLS sides of the live document's `https://` upstreams.
    upstream_tls: crate::upstream_tls::Registry,
    generation: u64,
    applied_at: Option<u64>,
    last_rejected: Option<Rejection>,
    /// Sequence and digest of the running document, when a controller
    /// pushed it; the sequence never goes down.
    pushed: Pushed,
    /// Addresses of the target names in the live document.
    resolved: Resolved,
    /// Resolution problems last reported, to log changes only.
    resolve_problems: Vec<String>,
    /// What the running document lacks of the stored one it was read from
    /// ([`Gateway::apply_stored`]); empty after any other apply.
    left_out: Vec<ModuleUse>,
    resolve_failures: resolve::Failures,
    refresher: Option<JoinHandle<()>>,
    /// The memory sampler and the settings it runs with.
    memory_task: Option<(ployrix_gateway_config::MemoryShedding, JoinHandle<()>)>,
    /// Certificates from the document's files, before ACME ones are added.
    explicit_certs: CertStore,
    /// The document's certificates as the file watch knows them, in the
    /// order of `certificates`.
    watched: Vec<crate::cert_watch::Watched>,
    cert_watch_task: Option<JoinHandle<()>>,
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    acme_task: Option<JoinHandle<()>>,
    /// Pages read from routes' `errors.dir` at the last apply, by route id
    /// (kept for snapshots rebuilt between applies).
    error_files: HashMap<String, Arc<std::collections::BTreeMap<String, String>>>,
    /// The databases read at the last apply (`geoip`); kept for
    /// snapshots rebuilt between applies, and as the live ones when a new
    /// file is refused.
    geoip: crate::geoip::Databases,
    /// The document's `blocklist` with the lists it keeps up to date.
    blocklist: Option<Arc<crate::blocklist::Blocklist>>,
    /// Consumers and JWT providers of the live document (`api_gateway`);
    /// kept for snapshots rebuilt between applies.
    #[cfg(feature = "api-gateway")]
    api: Option<Arc<crate::api_gateway::ApiRuntime>>,
    /// Providers, models, prices and budgets of the live document
    /// (`ai_gateway`); kept for snapshots rebuilt between applies.
    #[cfg(feature = "ai-gateway")]
    ai: Option<Arc<crate::ai_gateway::AiRuntime>>,
}

/// The gateway: data plane state plus the serialized control path.
#[derive(Debug)]
pub struct Gateway {
    plane: DataPlane,
    drain: watch::Sender<bool>,
    state_dir: Option<PathBuf>,
    control: Mutex<ControlState>,
    /// Applies take turns, in the order they came. Who holds this must not
    /// apply anything.
    turn: Mutex<()>,
    lookup: Lookup,
    me: Weak<Gateway>,
    challenges: Arc<acme::Challenges>,
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    acme_wake: Arc<Notify>,
    acme_status: std::sync::Mutex<Vec<acme::AcmeStatus>>,
    /// ACME certificates an operator asked to renew now (admin API).
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    acme_force: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Failing certificates and their next attempts. Held here, not in
    /// the issuance task: it outlives a document without certificates.
    #[cfg(feature = "acme")]
    acme_backoff: std::sync::Mutex<acme::Backoff>,
    /// ACME certificates of the live document that a label source added
    /// (not the operator's own), and the orders started for them.
    #[cfg(feature = "acme")]
    label_certificates: std::sync::Mutex<std::collections::HashSet<String>>,
    #[cfg(feature = "acme")]
    label_orders: std::sync::Mutex<acme::OrderBudget>,
    access_log: std::sync::Mutex<Option<Arc<crate::access_log::AccessLog>>>,
    recent: Arc<crate::recent::Recent>,
    /// Made by the first document with a cache, kept across reloads
    /// (sized by each document), dropped when the `http_cache` module is
    /// disabled.
    #[cfg(feature = "cache")]
    cache: std::sync::Mutex<Option<Arc<crate::cache::Cache>>>,
    /// Refreshes and warm-ups of the cache; started with the first
    /// document that has a cache, stopped when the module is disabled.
    #[cfg(feature = "cache")]
    background: std::sync::Mutex<Option<Arc<crate::warm::Background>>>,
    /// Modules this process runs because of its flags (`--docker`,
    /// `--otlp-endpoint`, ...): a document may not disable them.
    process_users: std::sync::Mutex<std::collections::BTreeMap<ModuleId, Vec<&'static str>>>,
    /// Login-guard counts by tenant and route, kept across reloads.
    guards: crate::login_guard::Registry,
    /// Rate-limit buckets by tenant and route, kept across applies.
    rates: crate::middleware::RateStates,
    /// The panel's exchange of counts with other gateways (ADR G0020).
    shared_usage: crate::shared_usage::SharedUsage,
    /// Concurrency gates (routes, tenants, upstreams) across reloads.
    gates: crate::overload::Gates,
    /// Memory shedding's state (`limits.memory_shedding`).
    pressure: Arc<crate::memory::Pressure>,
    /// JWT providers (keys, refresh tasks), kept across reloads while
    /// their settings do not change; empty while nothing uses them.
    #[cfg(feature = "api-gateway")]
    jwks: crate::api_gateway::jwks::Registry,
    /// Quota counters, analytics, consumers' rate-limit buckets,
    /// introspection caches, OIDC sessions and LDAP sign-ins: kept across
    /// reloads.
    #[cfg(feature = "api-gateway")]
    api_shared: crate::api_gateway::Shared,
    /// Writes day and month quota counters to the state directory
    /// (`api_gateway.quotas.persist`); runs while a document has them.
    #[cfg(feature = "api-gateway")]
    quota_flusher: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Set once the saved quota counters were read (at the first apply
    /// that persists them).
    #[cfg(feature = "api-gateway")]
    quotas_loaded: std::sync::atomic::AtomicBool,
    /// AI spend counters, usage analytics and the running providers:
    /// kept across reloads.
    #[cfg(feature = "ai-gateway")]
    ai_shared: crate::ai_gateway::AiShared,
    /// Writes the day's and month's AI spend to the state directory
    /// (`ai_gateway.persist`); runs while a document has budgets.
    #[cfg(feature = "ai-gateway")]
    ai_flusher: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    #[cfg(feature = "ai-gateway")]
    ai_loaded: std::sync::atomic::AtomicBool,
    node_id: std::sync::OnceLock<String>,
    /// Set when the configuration comes from a provider of this process
    /// (Docker labels, a Kubernetes cluster): `PUT /config` is then refused
    /// with this reason.
    config_owner: std::sync::OnceLock<String>,
    /// Providers' reports for `GET /providers`, by provider name.
    providers: std::sync::Mutex<std::collections::BTreeMap<&'static str, serde_json::Value>>,
    /// Releases copied here by the panel (`--content-dir`).
    content: std::sync::OnceLock<Arc<crate::content::ContentStore>>,
}

impl Gateway {
    /// Removes cached responses of `tenant`: all of them, or those that
    /// match `filter` (host, path prefix, URLs, tags).
    #[cfg(feature = "cache")]
    pub fn purge_cache(&self, tenant: &str, filter: &crate::cache::PurgeFilter) -> usize {
        self.cache_handle().map_or(0, |c| c.purge(tenant, filter))
    }

    /// Like [`Gateway::purge_cache`], but the shared pages that match are
    /// marked stale and refreshed (see [`crate::cache::Cache::purge_soft`]).
    #[cfg(feature = "cache")]
    pub fn purge_cache_soft(&self, tenant: &str, filter: &crate::cache::PurgeFilter) -> usize {
        self.cache_handle()
            .map_or(0, |c| c.purge_soft(tenant, filter))
    }

    /// The response cache, if one was made.
    #[cfg(feature = "cache")]
    fn cache_handle(&self) -> Option<Arc<crate::cache::Cache>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The response cache, made now if no document made it yet.
    #[cfg(feature = "cache")]
    fn cache_or_new(&self) -> Arc<crate::cache::Cache> {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(Arc::default)
            .clone()
    }

    /// Starts the cache's background tasks if needed and tells them the
    /// live document: warm-ups of new or changed routes begin, those of
    /// changed or removed routes are cancelled.
    #[cfg(feature = "cache")]
    fn update_background(&self) {
        let snap = self.plane.snapshot.load_full();
        let bg = {
            let mut slot = self.background.lock().unwrap_or_else(|e| e.into_inner());
            match (&snap.cache, &*slot) {
                (_, Some(b)) => b.clone(),
                (Some(cache), None) => slot
                    .insert(crate::warm::Background::start(
                        cache.clone(),
                        self.plane.snapshot.clone(),
                        self.plane.client_requests.clone(),
                        self.plane.metrics.clone(),
                    ))
                    .clone(),
                (None, None) => return,
            }
        };
        bg.applied(&snap);
    }

    /// Stops what is left of modules the live document disables: the
    /// cache's background tasks and the cache itself (memory and the open
    /// disk tier; its files stay on disk). Other modules' runtime follows
    /// the document by itself (health checks, the resolver task, login
    /// counters exist only for the parts that use them).
    fn stop_disabled(&self, cfg: &GatewayConfig) {
        #[cfg(feature = "cache")]
        if !cfg.module_enabled(ModuleId::HttpCache) {
            let bg = self
                .background
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(b) = bg {
                b.stop();
            }
            self.cache.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
        #[cfg(not(feature = "cache"))]
        let _ = cfg;
    }

    /// Records that this process runs `m` because of `flag` (call before
    /// the first apply): documents that disable `m` are then refused.
    pub fn add_process_user(&self, m: ModuleId, flag: &'static str) {
        let mut users = self.process_users.lock().unwrap_or_else(|e| e.into_inner());
        let list = users.entry(m).or_default();
        if !list.contains(&flag) {
            list.push(flag);
        }
    }

    /// The flags that make this process run `m`.
    pub fn process_users(&self, m: ModuleId) -> Vec<&'static str> {
        self.process_users
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&m)
            .cloned()
            .unwrap_or_default()
    }

    /// The response cache, for tuning the timings of its background work
    /// (tests).
    #[cfg(feature = "cache")]
    #[doc(hidden)]
    pub fn cache(&self) -> Arc<crate::cache::Cache> {
        self.cache_or_new()
    }

    /// The cache's results per (tenant, host).
    #[cfg(feature = "cache")]
    pub fn cache_stats(&self, tenant: Option<&str>, host: Option<&str>) -> Vec<HostCacheStats> {
        self.cache_handle()
            .map(|c| c.host_stats(tenant, host))
            .unwrap_or_default()
    }

    /// The distinct paths cached for a tenant's host, most recently used
    /// first (no query strings, no private pages).
    #[cfg(feature = "cache")]
    pub fn cache_paths(&self, tenant: &str, host: &str, prefix: &str, limit: usize) -> Vec<String> {
        self.cache_handle()
            .map(|c| c.paths(tenant, host, prefix, limit))
            .unwrap_or_default()
    }

    pub fn new(state_dir: Option<PathBuf>) -> Arc<Self> {
        Self::with_lookup(state_dir, resolve::system_lookup())
    }

    /// Experimental: serves plain HTTP/1.1 requests on new connections
    /// with the gateway's own loop (`crate::http1_server`) instead of hyper's. The
    /// process default is on; `GATEWAY_HTTP1_FAST=0` turns it off.
    #[doc(hidden)]
    pub fn set_http1_fast(&self, on: bool) {
        self.plane
            .http1_fast
            .store(on, std::sync::atomic::Ordering::Relaxed);
        if on {
            crate::http1_server::enable_client();
        }
    }

    /// Whether plain forwards on connections served by the gateway's own
    /// loop go through the flat path (`crate::http1_flat`), from the next
    /// connection on. The process default is on; `GATEWAY_HTTP1_FLAT=0`
    /// turns it off, and so does `GATEWAY_HTTP1_FAST=0`, which turns the
    /// loop off. Without the loop ([`Self::set_http1_fast`]) this has no
    /// effect.
    #[doc(hidden)]
    pub fn set_http1_flat(&self, on: bool) {
        self.plane
            .http1_flat
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Requests waiting for a place on a route, a tenant or an upstream
    /// right now (for tests: that a request is queued, without guessing
    /// from how long its answer takes).
    #[doc(hidden)]
    pub fn queued_requests(&self) -> usize {
        self.gates.queued()
    }

    /// Requests whose upstream the flat path asked itself so far (for
    /// tests and measurements: that the path is in use).
    #[doc(hidden)]
    pub fn flat_served(&self) -> u64 {
        self.plane.http1_flat_served.get()
    }

    /// Serves client connections on `count` single-threaded workers from
    /// now on (see [`crate::connection_workers`]) instead of the runtime that accepts
    /// them. Once; connections already open stay where they are.
    pub fn start_connection_workers(&self, count: usize) -> std::io::Result<()> {
        self.plane.workers.start(count)
    }

    /// A gateway that resolves target names with `lookup`.
    pub fn with_lookup(state_dir: Option<PathBuf>, lookup: Lookup) -> Arc<Self> {
        // Outbound clients (ACME, DNS hook, OTLP) take the process default;
        // with both ring and aws-lc-rs linked (`post-quantum`) rustls cannot
        // pick one itself and would panic. An earlier choice is kept.
        let _ = rustls::crypto::CryptoProvider::install_default(std::sync::Arc::unwrap_or_clone(
            tls::provider(),
        ));
        let metrics = Arc::new(Metrics::new());
        let (drain, draining) = watch::channel(false);
        let plane = DataPlane {
            snapshot: Arc::new(ArcSwap::from_pointee(Snapshot::empty())),
            metrics: metrics.clone(),
            tracker: Arc::new(ConnTracker::default()),
            draining,
            tls_provider: tls::provider(),
            relayed_tls: Arc::default(),
            udp: Arc::default(),
            client_certs: Arc::default(),
            client_connections: Arc::default(),
            client_requests: Arc::default(),
            connections: crate::overload::Gate::new(0, 0, std::time::Duration::ZERO),
            parker: Arc::default(),
            workers: Arc::default(),
            http1_fast: Arc::new(std::sync::atomic::AtomicBool::new(
                crate::http1_server::enabled(),
            )),
            http1_flat: Arc::new(std::sync::atomic::AtomicBool::new(
                crate::http1_flat::enabled(),
            )),
            http1_flat_served: Arc::default(),
        };
        // The same switch the binary reads, so a library user (and the test
        // suites: `GATEWAY_CONNECTION_WORKERS=2 cargo test`) can serve on
        // connection workers too. Unset: the caller decides.
        if let Some(count) = crate::connection_workers::configured()
            && let Err(e) = plane.workers.start(count)
        {
            tracing::error!(error = %e, "cannot start the connection workers, connections are served on the shared runtime");
        }
        let pushed = state_dir.as_deref().map(read_pushed).unwrap_or_default();
        // Imports a crash interrupted leave only staging folders; nothing
        // published is touched here (no configuration is known yet).
        #[cfg(feature = "acme")]
        if let Some(dir) = state_dir.as_deref() {
            match crate::cert_store::prune(
                dir,
                &std::collections::HashSet::new(),
                SystemTime::UNIX_EPOCH,
                None,
            ) {
                Ok(p) if p.staging > 0 => tracing::warn!(
                    folders = p.staging,
                    "removed certificate imports a stop interrupted"
                ),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "could not check for interrupted certificate imports")
                }
            }
        }
        Arc::new_cyclic(|me| Self {
            #[cfg(feature = "cache")]
            cache: std::sync::Mutex::new(None),
            #[cfg(feature = "cache")]
            background: std::sync::Mutex::new(None),
            process_users: std::sync::Mutex::default(),
            guards: crate::login_guard::Registry::default(),
            rates: crate::middleware::RateStates::default(),
            shared_usage: crate::shared_usage::SharedUsage::default(),
            gates: crate::overload::Gates::default(),
            pressure: Arc::default(),
            #[cfg(feature = "api-gateway")]
            jwks: crate::api_gateway::jwks::Registry::default(),
            #[cfg(feature = "api-gateway")]
            api_shared: crate::api_gateway::Shared::new(metrics.clone()),
            #[cfg(feature = "api-gateway")]
            quota_flusher: std::sync::Mutex::new(None),
            #[cfg(feature = "api-gateway")]
            quotas_loaded: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "ai-gateway")]
            ai_shared: crate::ai_gateway::AiShared::default(),
            #[cfg(feature = "ai-gateway")]
            ai_flusher: std::sync::Mutex::new(None),
            #[cfg(feature = "ai-gateway")]
            ai_loaded: std::sync::atomic::AtomicBool::new(false),
            plane,
            drain,
            state_dir,
            turn: Mutex::new(()),
            control: Mutex::new(ControlState {
                health: HealthRegistry::new(metrics),
                listeners: HashMap::new(),
                clients: HashMap::new(),
                upstream_tls: crate::upstream_tls::Registry::default(),
                generation: 0,
                applied_at: None,
                last_rejected: None,
                pushed,
                resolved: Resolved::new(),
                resolve_problems: Vec::new(),
                left_out: Vec::new(),
                resolve_failures: resolve::Failures::new(),
                refresher: None,
                memory_task: None,
                explicit_certs: CertStore::default(),
                acme_task: None,
                watched: Vec::new(),
                cert_watch_task: None,
                error_files: HashMap::new(),
                geoip: crate::geoip::Databases::default(),
                blocklist: None,
                #[cfg(feature = "api-gateway")]
                api: None,
                #[cfg(feature = "ai-gateway")]
                ai: None,
            }),
            lookup,
            me: me.clone(),
            challenges: Arc::default(),
            acme_wake: Arc::new(Notify::new()),
            acme_status: std::sync::Mutex::new(Vec::new()),
            acme_force: std::sync::Mutex::new(std::collections::HashSet::new()),
            #[cfg(feature = "acme")]
            acme_backoff: std::sync::Mutex::default(),
            #[cfg(feature = "acme")]
            label_certificates: std::sync::Mutex::default(),
            #[cfg(feature = "acme")]
            label_orders: std::sync::Mutex::default(),
            access_log: std::sync::Mutex::new(None),
            recent: Arc::default(),
            node_id: std::sync::OnceLock::new(),
            config_owner: std::sync::OnceLock::new(),
            providers: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            content: std::sync::OnceLock::new(),
        })
    }

    /// Names this node in `/status` (set once, at start).
    pub fn set_node_id(&self, id: String) {
        let _ = self.node_id.set(id);
    }

    /// Makes a provider of this process the configuration's only source:
    /// `PUT /config` is refused with `reason`. Call it before the admin API
    /// listens, or a request in between is still applied.
    pub fn set_config_owner(&self, reason: String) {
        let _ = self.config_owner.set(reason);
    }

    /// Sets the content folder (once, at start): static and PHP roots in
    /// it must then be committed releases ([`crate::content`]).
    pub fn set_content(&self, store: Arc<crate::content::ContentStore>) {
        let _ = self.content.set(store);
    }

    pub fn content(&self) -> Option<&Arc<crate::content::ContentStore>> {
        self.content.get()
    }

    pub fn config_owner(&self) -> Option<&str> {
        self.config_owner.get().map(String::as_str)
    }

    /// Replaces a provider's report (`GET /providers`).
    pub fn set_provider_report(&self, name: &'static str, report: serde_json::Value) {
        self.providers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name, report);
    }

    pub fn provider_reports(&self) -> serde_json::Value {
        let map = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg_attr(not(feature = "acme"), allow(unused_mut))]
        let mut reports = serde_json::json!(*map);
        // Where a label source reports, so does the limit on the ACME
        // orders its certificates may start.
        #[cfg(feature = "acme")]
        if let Some(docker) = reports.get_mut("docker").and_then(|d| d.as_object_mut()) {
            let (used, deferred) = self
                .label_orders
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .report(SystemTime::now());
            docker.insert(
                "acme_orders".into(),
                serde_json::json!({
                    "limit": acme::LABEL_ORDERS_PER_WINDOW,
                    "limit_per_source": acme::LABEL_ORDERS_PER_SOURCE,
                    "window_seconds": acme::LABEL_ORDER_WINDOW.as_secs(),
                    "used": used,
                    "deferred_total": deferred,
                }),
            );
        }
        reports
    }

    /// Names of the live document's ACME certificates that a label source
    /// added: their orders share [`acme::LABEL_ORDERS_PER_WINDOW`]. Set
    /// by the source before it applies a document.
    #[cfg(feature = "acme")]
    pub fn set_label_certificates(&self, names: std::collections::HashSet<String>) {
        *self
            .label_certificates
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = names;
    }

    /// PEM certificate chain and key of an ACME certificate this node
    /// obtained, for distribution to other nodes by the control plane.
    /// Only names of the live document's `acme.certificates`.
    #[cfg(feature = "acme")]
    pub fn acme_certificate(&self, name: &str) -> Option<AcmeExport> {
        let snap = self.plane.snapshot.load();
        let acme = snap.config.acme.as_ref()?;
        let c = acme.certificates.iter().find(|c| c.name == name)?;
        let stored = acme::stored(acme, c)?;
        // Read as the data plane reads them (regular files of bounded
        // size); the key's bytes are wiped when the export is dropped.
        let text = |path: &Path, key: bool| {
            let (mut bytes, _) = tls::read_pem_file(path, key).ok()?;
            match String::from_utf8(std::mem::take(&mut *bytes)) {
                Ok(text) => Some(text),
                Err(e) => {
                    drop(zeroize::Zeroizing::new(e.into_bytes()));
                    None
                }
            }
        };
        let cert_pem = text(&stored.cert_path, false)?;
        let key_pem = text(&stored.key_path, true)?;
        Some(AcmeExport {
            name: c.name.clone(),
            hosts: c.hosts.clone(),
            not_after_unix: acme::not_after(cert_pem.as_bytes()).map(acme::unix),
            cert_pem,
            key_pem,
        })
    }

    /// Imports certificates from Traefik's ACME store for the live
    /// document's `acme.certificates` (see [`acme::import_traefik`]) and
    /// serves them at once.
    #[cfg(feature = "acme")]
    pub async fn import_acme(
        &self,
        store_json: impl AsRef<[u8]> + Send + 'static,
    ) -> Result<acme::ImportReport, String> {
        // Holds private keys: the caller hands over a buffer that wipes
        // itself when dropped, and it is dropped when the import is over.
        // Taken as it is, so no second copy of the keys is made here.
        let snap = self.plane.snapshot.load_full();
        let Some(a) = snap
            .config
            .acme
            .clone()
            .filter(|a| !a.certificates.is_empty())
        else {
            return Err("the live configuration has no ACME certificates to import into".into());
        };
        let provider = self.plane.tls_provider.clone();
        let report = tokio::task::spawn_blocking(move || {
            acme::import_traefik(
                &a,
                store_json.as_ref(),
                &provider,
                std::time::SystemTime::now(),
            )
        })
        .await
        .map_err(|e| format!("import task failed: {e}"))??;
        if !report.imported.is_empty() {
            self.reload_acme(&snap.config).await;
            // The issuance task recomputes what is due and its status.
            self.acme_wake.notify_one();
        }
        Ok(report)
    }

    #[cfg(feature = "acme")]
    /// Queues an ACME certificate of the live document for renewal now.
    pub fn acme_renew_now(&self, name: &str) -> Result<(), String> {
        let snap = self.plane.snapshot.load();
        let known = snap
            .config
            .acme
            .as_ref()
            .is_some_and(|a| a.certificates.iter().any(|c| c.name == name));
        if !known {
            return Err(format!(
                "no ACME certificate named '{name}' in the live configuration"
            ));
        }
        if let Ok(mut f) = self.acme_force.lock() {
            f.insert(name.to_owned());
        }
        self.acme_wake.notify_one();
        Ok(())
    }

    /// Every certificate the live document serves, read from its files
    /// (`GET /certificates`).
    pub async fn certificate_inventory(&self) -> Vec<crate::cert_store::CertInfo> {
        let status = self.status().await;
        let cfg = self.plane.snapshot.load().config.clone();
        tokio::task::spawn_blocking(move || {
            crate::cert_store::inventory(&cfg, &status.acme, &status.certificate_problems)
        })
        .await
        .unwrap_or_default()
    }

    #[cfg(feature = "acme")]
    /// Validates and stores a PEM pair under the state directory
    /// (`POST /certificates/import`); the document is not changed.
    pub async fn import_certificate(
        &self,
        req: crate::cert_store::ImportRequest,
    ) -> Result<crate::cert_store::Imported, String> {
        let Some(dir) = self.state_dir.clone() else {
            return Err("the gateway runs without --state-dir: there is nowhere to keep imported certificates".into());
        };
        let provider = self.plane.tls_provider.clone();
        tokio::task::spawn_blocking(move || {
            crate::cert_store::import(&dir, &req, &provider, SystemTime::now())
        })
        .await
        .map_err(|e| format!("import task failed: {e}"))?
    }

    #[cfg(feature = "acme")]
    /// Removes imported pairs nobody uses (`POST /certificates/prune`): not
    /// named in `keep` nor by the running configuration, and imported more
    /// than `older_than` ago, or just the import folder `only`. Staging
    /// folders of interrupted imports go too.
    pub async fn prune_certificates(
        &self,
        keep: Vec<PathBuf>,
        older_than: std::time::Duration,
        only: Option<PathBuf>,
    ) -> Result<crate::cert_store::Pruned, String> {
        let Some(dir) = self.state_dir.clone() else {
            return Ok(crate::cert_store::Pruned::default());
        };
        let mut keep: std::collections::HashSet<PathBuf> = keep.into_iter().collect();
        for c in certificate_files(&self.plane.snapshot.load().config) {
            keep.insert(c.cert_path);
            keep.insert(c.key_path);
        }
        let cutoff = SystemTime::now()
            .checked_sub(older_than)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        tokio::task::spawn_blocking(move || {
            crate::cert_store::prune(&dir, &keep, cutoff, only.as_deref())
        })
        .await
        .map_err(|e| format!("prune task failed: {e}"))?
    }

    /// Requests as they are answered (`POST /requests`).
    pub fn recent(&self) -> &Arc<crate::recent::Recent> {
        &self.recent
    }

    /// Writes the access log to `log` from the next applied document on;
    /// call it before the first apply.
    pub fn set_access_log(&self, log: Arc<crate::access_log::AccessLog>) {
        self.plane.metrics.watch_log("access", log.lost());
        if let Ok(mut l) = self.access_log.lock() {
            *l = Some(log);
        }
    }

    /// The live document's consumers without key digests
    /// (`GET /api-gateway/consumers`).
    #[cfg(feature = "api-gateway")]
    pub fn api_consumers(&self) -> serde_json::Value {
        let snap = self.plane.snapshot.load();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let consumers: Vec<serde_json::Value> = snap
            .config
            .api_gateway
            .iter()
            .flat_map(|a| &a.consumers)
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "name": c.name,
                    "tags": c.tags,
                    "enabled": c.enabled,
                    "api_keys": c.api_keys.iter().map(|k| serde_json::json!({
                        "id": k.id,
                        "prefix": format!("{}{}", ployrix_gateway_config::api_gateway::API_KEY_PREFIX, k.id),
                        "scopes": k.scopes,
                        "label": k.label,
                        "created_at": k.created_at,
                        "expires_at": k.expires_at,
                        "revoked": k.revoked,
                        "state": if k.revoked { "revoked" } else if k.active_at(now) { "active" } else { "expired" },
                    })).collect::<Vec<_>>(),
                    "jwt_subjects": c.jwt_subjects,
                })
            })
            .collect();
        serde_json::json!({ "consumers": consumers })
    }

    /// The blocklist's sources (`GET /blocklist`).
    pub fn blocklist(&self) -> Vec<crate::blocklist::Status> {
        let snap = self.plane.snapshot.load();
        snap.blocklist
            .as_ref()
            .map(|b| b.statuses())
            .unwrap_or_default()
    }

    /// Each JWT provider's keys and fetch state
    /// (`GET /api-gateway/jwt-providers`).
    #[cfg(feature = "api-gateway")]
    pub fn jwt_providers(&self) -> Vec<crate::api_gateway::jwks::ProviderStatus> {
        self.jwks.statuses()
    }

    /// A running JWT provider (tests).
    #[cfg(feature = "api-gateway")]
    #[doc(hidden)]
    pub fn jwt_provider(&self, id: &str) -> Option<Arc<crate::api_gateway::jwks::Provider>> {
        self.jwks.get(id)
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.plane.metrics
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.plane.snapshot.load_full()
    }

    /// Validates and applies a document. On any error nothing changes.
    pub async fn apply(&self, cfg: GatewayConfig) -> Result<Applied, ApplyError> {
        self.apply_if(cfg, None).await
    }

    /// Counts and reports a reload whose document could not even be read,
    /// like one that was refused: `/status` and the metrics would otherwise
    /// show nothing of it. Not reported when the generation is no longer
    /// `since`: a newer document is live, which this one says nothing about.
    pub async fn reload_failed(&self, why: &str, since: Option<u64>) {
        let mut st = self.control.lock().await;
        if since.is_some_and(|g| g != st.generation) {
            return;
        }
        // A JSON error quotes the value it stumbled over, which can be a
        // secret; the panel shows this to people who may not see those.
        let message = match why.rfind(" at line ") {
            Some(at) => format!(
                "the configuration file is not valid JSON for the schema{}; the log says why",
                &why[at..]
            ),
            None => why.to_owned(),
        };
        self.plane.metrics.reload(false, st.generation);
        st.last_rejected = Some(Rejection {
            at_unix: now_unix(),
            revision: None,
            errors: vec![ployrix_gateway_config::ConfigError {
                path: String::new(),
                message,
            }],
        });
    }

    /// As [`Self::apply`], but only when the running generation is
    /// `expected` (checked under the same lock as the swap, so two writers
    /// that read the same state cannot both win). `None`: no precondition.
    pub async fn apply_if(
        &self,
        cfg: GatewayConfig,
        expected: Option<u64>,
    ) -> Result<Applied, ApplyError> {
        self.apply_versioned(cfg, expected, None).await
    }

    /// As [`Self::apply_if`], for a document a management controller
    /// pushed: a `sequence` below the running one is refused (equal is a
    /// re-push of the same version and allowed), and after the swap the
    /// sequence and digest are kept (and saved with the last known good
    /// document). A document without `pushed` (a local file) keeps the
    /// sequence high-water mark and clears the digest.
    pub async fn apply_versioned(
        &self,
        cfg: GatewayConfig,
        expected: Option<u64>,
        pushed: Option<Pushed>,
    ) -> Result<Applied, ApplyError> {
        self.apply_with(cfg, expected, pushed, Vec::new(), false)
            .await
    }

    /// Applies a document read with [`Self::read_lkg`]. When parts of it
    /// were left out (this build lacks their module, or they would trust
    /// nearly every peer as a proxy), the rest is served,
    /// each part is logged as an error and reported by `/status` and
    /// `/modules` until another document is applied, and the stored
    /// document is not written again: a build that has the module serves
    /// it whole.
    pub async fn apply_stored(&self, stored: StoredConfig) -> Result<Applied, ApplyError> {
        let StoredConfig { config, left_out } = stored;
        // A provider applies the same stored base again at every container
        // change: the parts are logged when the list changes, not each time.
        let repeated = self.control.lock().await.left_out == left_out;
        let applied = self
            .apply_with(config, None, None, left_out.clone(), true)
            .await?;
        if !left_out.is_empty() && !repeated {
            for u in &left_out {
                tracing::error!(
                    path = %u.path,
                    what = %u.what,
                    "not served: this part of the last known good configuration needs a module this build lacks, or would trust nearly every peer as a proxy"
                );
            }
            tracing::error!(
                left_out = left_out.len(),
                routes_served = self.plane.snapshot.load().config.routes.len(),
                "the last known good configuration holds parts this build leaves out (the AI gateway when it is not included; listener trusted_proxies that trust nearly every peer, served trusting no proxy): those parts are NOT served, the rest is; the stored document is unchanged. Install a build with the `ai-gateway` feature if that is what is missing, or apply a configuration without these parts"
            );
        }
        Ok(applied)
    }

    /// `left_out`: what `cfg` lacks of the stored document it was read
    /// from; when not empty, the stored document is kept as it is.
    /// `stored`: `cfg` is the last known good document, checked with
    /// [`GatewayConfig::validate_stored`] rather than as a new write.
    async fn apply_with(
        &self,
        cfg: GatewayConfig,
        expected: Option<u64>,
        pushed: Option<Pushed>,
        left_out: Vec<ModuleUse>,
        stored: bool,
    ) -> Result<Applied, ApplyError> {
        let stopping = || ApplyError::Busy("the gateway is stopping".to_owned());
        let me = self.me.upgrade().ok_or_else(stopping)?;
        // In a task of its own: an apply that has begun goes on to its end,
        // also when who asked for it is gone (a request to the admin API
        // that is given up). One that ended on the way would leave a
        // document stored, and only a part of it in use.
        let whole = async move {
            me.apply_whole(cfg, expected, pushed, left_out, stored)
                .await
        };
        match tokio::spawn(whole).await {
            Ok(result) => result,
            Err(e) => match e.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => Err(stopping()),
            },
        }
    }

    async fn apply_whole(
        &self,
        mut cfg: GatewayConfig,
        expected: Option<u64>,
        pushed: Option<Pushed>,
        left_out: Vec<ModuleUse>,
        stored: bool,
    ) -> Result<Applied, ApplyError> {
        // One after the other, also while a folder or a file is waited for:
        // an older document does not replace one that came later. (Nothing
        // but an apply needs this: the status, or a certificate that was
        // renewed, does not wait here.)
        let _turn = self.turn.lock().await;
        cfg.compact();
        // The folders of the sites, as far as they answer. One on storage
        // that does not is waited for: before the control lock, so that
        // nobody else waits, too. (Held until the sites are made, which
        // take what was found.)
        #[cfg(feature = "hosting")]
        let _roots = crate::document_root::of_sites(&cfg).await;
        // The other files it names are read below, while the control lock is
        // held. One that does not answer is waited for here, and then fails
        // there at once.
        let files = files_named_by(&cfg);
        if !files.is_empty() {
            let asked = tokio::task::spawn_blocking(move || crate::waiting::ask_for(&files));
            let _ = asked.await;
        }
        // Roots in the content folder must be committed releases; the hold
        // keeps any from being removed until the document is applied. It is
        // taken before the control lock (never while holding it), so a busy
        // content folder cannot stall /status or other applies, and only
        // for a bounded time.
        let content = self.content.get();
        let _held = match content {
            Some(c) => match tokio::time::timeout(CONTENT_HOLD_WITHIN, c.hold()).await {
                Ok(g) => Some(g),
                Err(_) => {
                    tracing::warn!("configuration not applied: the content folder stayed busy");
                    return Err(ApplyError::Busy(format!(
                        "the content folder stayed busy for {} s",
                        CONTENT_HOLD_WITHIN.as_secs()
                    )));
                }
            },
            None => None,
        };
        let mut st = self.control.lock().await;
        if let Some(expected) = expected
            && st.generation != expected
        {
            return Err(ApplyError::Stale {
                expected,
                current: st.generation,
            });
        }
        if let Some((given, current)) = pushed
            .as_ref()
            .and_then(|p| p.sequence)
            .zip(st.pushed.sequence)
            && given < current
        {
            return Err(ApplyError::StaleSequence { given, current });
        }
        // At the running sequence only the same document is accepted (a
        // re-push, e.g. the reconcile after a restart): the digest is of
        // the controller's stored bytes, so it is stable for one version.
        if let Some(p) = pushed.as_ref()
            && let (Some(given), Some(current)) = (p.sequence, st.pushed.sequence)
            && given == current
            && let (Some(theirs), Some(ours)) = (p.digest.as_deref(), st.pushed.digest.as_deref())
            && theirs != ours
        {
            return Err(ApplyError::ConflictingSequence { sequence: given });
        }
        let revision = cfg.revision.clone();
        let missing = content.map(|c| c.check(&cfg)).unwrap_or_default();
        let result = if missing.is_empty() {
            self.apply_locked(&mut st, &mut cfg, left_out.is_empty(), stored)
                .await
        } else {
            Err(ApplyError::Invalid(ValidationErrors(missing)))
        };
        if result.is_ok() {
            st.left_out = left_out;
            let next = match pushed {
                Some(p) => Pushed {
                    sequence: p.sequence.or(st.pushed.sequence),
                    digest: p.digest,
                },
                None => Pushed {
                    sequence: st.pushed.sequence,
                    digest: None,
                },
            };
            if next != st.pushed {
                if let Some(dir) = &self.state_dir
                    && let Err(e) = persist_pushed(dir, &next)
                {
                    tracing::warn!(error = %e, "cannot save the pushed configuration sequence");
                }
                st.pushed = next;
            }
        }
        match &result {
            Ok(a) => {
                self.plane.metrics.reload(true, a.generation);
                tracing::info!(generation = a.generation, revision = ?a.revision, "configuration applied");
                for w in cfg.warnings() {
                    tracing::warn!(path = %w.path, "{}", w.message);
                }
            }
            Err(e) => {
                self.plane.metrics.reload(false, st.generation);
                let stays = if st.generation == 0 {
                    ""
                } else {
                    "; previous configuration stays live"
                };
                tracing::warn!(revision = ?revision, error = %e, "configuration rejected{stays}");
                st.last_rejected = Some(Rejection {
                    at_unix: now_unix(),
                    revision,
                    errors: e.details(),
                });
            }
        }
        result
    }

    async fn apply_locked(
        &self,
        st: &mut ControlState,
        cfg: &mut GatewayConfig,
        persist: bool,
        stored: bool,
    ) -> Result<Applied, ApplyError> {
        cfg.normalize();
        beside_the_rest(|| match stored {
            true => cfg.validate_stored(),
            false => cfg.validate(),
        })
        .map_err(ApplyError::Invalid)?;
        // A route that cannot be placed as written refuses a new write
        // here, before anything changes. A stored document is served with
        // such a route answering 503 on its hosts and path instead: at
        // start, refusing it would leave the gateway with nothing.
        let _expressions = if stored {
            Vec::new()
        } else {
            let (unplaceable, expressions) =
                beside_the_rest(|| crate::snapshot::unplaceable_routes(cfg));
            if !unplaceable.is_empty() {
                return Err(ApplyError::Invalid(ValidationErrors(unplaceable)));
            }
            expressions
        };
        self.check_process_users(cfg)?;
        #[cfg(not(feature = "acme"))]
        if cfg
            .acme
            .as_ref()
            .is_some_and(|a| !a.certificates.is_empty())
        {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: "acme".into(),
                    message: "this gateway was built without ACME support".into(),
                },
            ])));
        }
        #[cfg(not(feature = "dns-check"))]
        if cfg.acme.as_ref().is_some_and(|a| {
            a.dns_hook
                .as_ref()
                .is_some_and(|h| h.propagation_check.is_some())
                || a.dns_provider
                    .as_ref()
                    .is_some_and(|p| p.propagation_check.is_some())
        }) {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: "acme.propagation_check".into(),
                    message: "this gateway was built without the DNS propagation check (feature dns-check)".into(),
                },
            ])));
        }
        #[cfg(not(feature = "http3"))]
        if let Some(i) = cfg.listeners.iter().position(|l| l.http3.is_some()) {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: format!("listeners[{i}].http3"),
                    message: "this gateway was built without HTTP/3 support".into(),
                },
            ])));
        }
        #[cfg(not(feature = "hosting"))]
        if let Some(i) = cfg.routes.iter().position(|r| {
            matches!(
                r.action,
                ployrix_gateway_config::RouteAction::Static(_)
                    | ployrix_gateway_config::RouteAction::Php(_)
            )
        }) {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: format!("routes[{i}].action"),
                    message: "this gateway was built without the hosting engine".into(),
                },
            ])));
        }
        #[cfg(not(feature = "cache"))]
        if cfg.cache.is_some() {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: "cache".into(),
                    message: "this gateway was built without the cache".into(),
                },
            ])));
        }
        #[cfg(not(feature = "api-gateway"))]
        if let Some(path) = cfg
            .api_gateway
            .as_ref()
            .map(|_| "api_gateway".to_owned())
            .or_else(|| {
                cfg.routes
                    .iter()
                    .position(|r| r.middlewares.uses_api_gateway())
                    .map(|i| format!("routes[{i}].middlewares"))
            })
        {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path,
                    message: "this gateway was built without the API Gateway (feature api-gateway)"
                        .into(),
                },
            ])));
        }
        #[cfg(not(feature = "ai-gateway"))]
        if let Some(path) = cfg
            .ai_gateway
            .as_ref()
            .map(|_| "ai_gateway".to_owned())
            .or_else(|| {
                cfg.routes
                    .iter()
                    .position(|r| matches!(r.action, ployrix_gateway_config::RouteAction::Ai(_)))
                    .map(|i| format!("routes[{i}].action"))
            })
        {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path,
                    message: ployrix_gateway_config::modules::AI_GATEWAY_NOT_BUILT.into(),
                },
            ])));
        }
        #[cfg(not(feature = "compression"))]
        if let Some(i) = cfg.routes.iter().position(|r| r.middlewares.compress) {
            return Err(ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: format!("routes[{i}].middlewares.compress"),
                    message: "this gateway was built without compression".into(),
                },
            ])));
        }
        // Error page files are read now, once, never on the request path.
        let error_files = if cfg.routes.iter().any(|r| {
            r.middlewares
                .errors
                .as_ref()
                .is_some_and(|e| e.dir.is_some())
        }) {
            let doc = cfg.clone();
            tokio::task::spawn_blocking(move || crate::error_page::load_dirs(&doc))
                .await
                .map_err(|e| {
                    ApplyError::Invalid(ValidationErrors(vec![
                        ployrix_gateway_config::ConfigError {
                            path: "routes".into(),
                            message: format!("reading error pages failed: {e}"),
                        },
                    ]))
                })?
                .map_err(|e| ApplyError::Invalid(ValidationErrors(vec![e])))?
        } else {
            HashMap::new()
        };
        // The databases are read now, once, on every apply (so a replaced
        // file is picked up), never on the request path. A file that
        // cannot be used refuses the apply and the previous databases stay
        // live. The AS numbers only when a rule names one: they are the
        // larger file.
        let refuse = |path: &str, message: String| {
            ApplyError::Invalid(ValidationErrors(vec![
                ployrix_gateway_config::ConfigError {
                    path: path.into(),
                    message,
                },
            ]))
        };
        let of = |f: fn(&ployrix_gateway_config::GeoIp) -> &Option<PathBuf>| {
            cfg.geoip.as_ref().and_then(|g| f(g).clone())
        };
        let mut geoip = crate::geoip::Databases::default();
        if let Some(p) = of(|g| &g.database) {
            let at = "geoip.database";
            let db = tokio::task::spawn_blocking(move || crate::geoip::GeoDb::open(&p))
                .await
                .map_err(|e| refuse(at, format!("reading the database failed: {e}")))?
                .map_err(|e| refuse(at, e))?;
            geoip.country = Some(Arc::new(db));
        }
        if let Some(p) = of(|g| &g.asn_database).filter(|_| cfg.uses_asns()) {
            let at = "geoip.asn_database";
            let db = tokio::task::spawn_blocking(move || crate::geoip::AsnDb::open(&p))
                .await
                .map_err(|e| refuse(at, format!("reading the database failed: {e}")))?
                .map_err(|e| refuse(at, e))?;
            geoip.asn = Some(Arc::new(db));
        }
        // Files are read now, addresses fetched later by the lists' own
        // tasks: a server that is down does not refuse a document.
        let blocklist = match cfg.blocklist.clone() {
            None => None,
            Some(b) => {
                let (before, dir) = (st.blocklist.clone(), self.state_dir.clone());
                let (asn, metrics) = (geoip.asn.clone(), self.plane.metrics.clone());
                let made = tokio::task::spawn_blocking(move || {
                    crate::blocklist::Blocklist::prepare(
                        &b,
                        before.as_deref(),
                        dir.as_deref(),
                        asn,
                        metrics,
                        stored,
                    )
                })
                .await
                .map_err(|e| refuse("blocklist", format!("reading the lists failed: {e}")))?
                .map_err(|(at, e)| refuse(&at, e))?;
                Some(Arc::new(made))
            }
        };
        // Consumers and JWT providers: built now (a provider's CA bundle is
        // read here), started after the swap. JWKS are fetched by the
        // providers' tasks, never by the apply: an issuer that is down
        // does not refuse a document.
        #[cfg(feature = "api-gateway")]
        let api = beside_the_rest(|| {
            crate::api_gateway::ApiRuntime::prepare(cfg, &self.jwks, &self.api_shared)
        })
        .map_err(|e| ApplyError::Invalid(ValidationErrors(vec![e])))?;
        // Saved day and month quota counters are read before the first
        // document that counts them is served (a restart does not reset a
        // monthly quota).
        #[cfg(feature = "api-gateway")]
        if let Some(dir) = &self.state_dir
            && api.as_ref().is_some_and(|a| a.quota_settings.persist)
            && !self
                .quotas_loaded
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            let (q, d) = (self.api_shared.quotas.clone(), dir.clone());
            let _ = tokio::task::spawn_blocking(move || {
                q.load(&d, crate::api_gateway::now_unix());
            })
            .await;
        }
        // AI providers: built now (CA bundles read here); keys are read
        // from their files at the first call, never by the apply.
        #[cfg(feature = "ai-gateway")]
        let ai = beside_the_rest(|| crate::ai_gateway::AiRuntime::prepare(cfg, &self.ai_shared))
            .map_err(|e| ApplyError::Invalid(ValidationErrors(vec![e])))?;
        // Saved AI spend is read before the first document with budgets is
        // served (a restart does not reset a monthly budget).
        #[cfg(feature = "ai-gateway")]
        if let Some(dir) = &self.state_dir
            && ai.as_ref().is_some_and(|a| a.persist)
            && !self
                .ai_loaded
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            let (b, d) = (self.ai_shared.budgets.clone(), dir.clone());
            let _ = tokio::task::spawn_blocking(move || {
                b.load(&d, crate::api_gateway::now_unix());
            })
            .await;
        }
        crate::client_cert::check_document(cfg)
            .and_then(|()| crate::upstream_tls::check_document(cfg))
            .map_err(|e| ApplyError::Invalid(ValidationErrors(vec![e])))?;
        // Stamped through the files as read, so a change after the read
        // is seen by the file watch.
        let (explicit, keys, stamps) = beside_the_rest(|| {
            CertStore::load_stamped(&certificate_files(cfg), &self.plane.tls_provider)
        })?;
        let (certs, acme_problems) = beside_the_rest(|| self.with_acme_certs(&explicit, cfg));
        // Name lookups never reject a document: DNS is outside the
        // document's control, and a failure keeps the previous addresses.
        let pass =
            resolve::resolve_all(cfg, &self.lookup, &st.resolved, &st.resolve_failures).await;

        // Listeners to add are those whose name is new or whose address or
        // protocol changed; bind them now so a busy port rejects the apply.
        let mut to_bind: Vec<&Listener> = Vec::new();
        for l in &cfg.listeners {
            match st.listeners.get(&l.name) {
                Some(running) if same_socket(&running.spec, l) => {}
                _ => to_bind.push(l),
            }
        }
        // HTTP/3 switched on for a listener that keeps running: its UDP
        // socket is bound now too.
        #[cfg(feature = "http3")]
        let mut h3_bound = Vec::new();
        #[cfg(feature = "http3")]
        for l in &cfg.listeners {
            if let Some(running) = st.listeners.get(&l.name)
                && same_socket(&running.spec, l)
                && l.http3.is_some()
                && !running.serves_h3()
            {
                let udp =
                    crate::http3::bind(running.local_addr).map_err(|source| ApplyError::Bind {
                        name: l.name.clone(),
                        address: running.local_addr,
                        source,
                    })?;
                h3_bound.push((l.name.clone(), udp));
            }
        }
        let mut bound = Vec::new();
        for l in to_bind {
            // An address held by a listener that this apply removes or
            // replaces is released first only after the swap, so rebinding
            // the same address under a new name needs two applies.
            let b = BoundListener::bind(l, self.plane.workers.count())
                .await
                .map_err(|source| ApplyError::Bind {
                    name: l.name.clone(),
                    address: l.address,
                    source,
                })?;
            bound.push(b);
        }

        if persist && let Some(dir) = &self.state_dir {
            persist_lkg(dir, cfg).map_err(ApplyError::Persist)?;
        }

        let mut notices = pass.problems.clone();
        notices.extend(acme_problems);

        // Past this point nothing fails.
        for p in &pass.problems {
            tracing::warn!("{p}");
        }
        st.resolve_problems = pass.problems;
        st.resolve_failures = pass.failures;
        st.resolved = pass.resolved;
        st.explicit_certs = explicit;
        st.watched = stamps
            .into_iter()
            .zip(keys)
            .map(|(stamp, key)| crate::cert_watch::Watched {
                stamp,
                key,
                problem: None,
            })
            .collect();
        self.plane.metrics.set_cert_file_failing(&[]);
        st.error_files = error_files;
        st.geoip = geoip;
        if let Some(b) = &blocklist {
            b.start();
        }
        st.blocklist = blocklist;
        #[cfg(feature = "api-gateway")]
        {
            st.api = api;
        }
        #[cfg(feature = "ai-gateway")]
        {
            st.ai = ai;
        }
        st.generation += 1;
        let generation = st.generation;
        self.install(st, Arc::new(cfg.clone()), certs).await;
        // Running listeners see the new total at once.
        self.plane.connections.set(
            cfg.limits.effective_max_connections() as usize,
            0,
            std::time::Duration::ZERO,
        );
        self.plane.udp.give_back(&self.plane.connections);
        #[cfg(feature = "api-gateway")]
        {
            self.jwks.commit(
                &st.api
                    .as_ref()
                    .map(|a| a.all_providers())
                    .unwrap_or_default(),
            );
            self.api_shared.commit(st.api.as_deref());
            self.ensure_quota_flusher(st.api.as_deref());
        }
        #[cfg(feature = "ai-gateway")]
        {
            self.ai_shared.commit(st.ai.as_ref());
            self.ensure_ai_flusher(st.ai.as_deref());
        }
        self.stop_disabled(cfg);
        #[cfg(feature = "cache")]
        self.update_background();
        self.ensure_refresher(st, cfg);
        self.ensure_cert_watch(st, cfg);
        self.ensure_memory_sampler(st, cfg);
        #[cfg(feature = "acme")]
        self.ensure_acme(st, cfg);

        // Stop listeners that are gone or replaced, then start new ones.
        let keep: HashMap<&str, &Listener> =
            cfg.listeners.iter().map(|l| (l.name.as_str(), l)).collect();
        st.listeners.retain(|name, running| {
            let stays = keep
                .get(name.as_str())
                .is_some_and(|l| same_socket(l, &running.spec));
            if stays && let Some(l) = keep.get(name.as_str()) {
                // Trust settings live in the snapshot; keep the spec current.
                running.spec = (*l).clone();
                running.set_max_connections(cfg.limits.max_connections_per_listener);
                if l.http3.is_none() {
                    running.stop_h3();
                }
            }
            if !stays {
                running.stop();
            }
            stays
        });
        #[cfg(feature = "http3")]
        for (name, udp) in h3_bound {
            if let Some(running) = st.listeners.get_mut(&name) {
                running.start_h3(
                    udp,
                    self.plane.clone(),
                    cfg.limits.max_connections_per_listener,
                );
            }
        }
        for b in bound {
            let name = b.spec.name.clone();
            let running = start(
                b,
                self.plane.clone(),
                cfg.limits.max_connections_per_listener,
            )
            .map_err(|source| ApplyError::Tls {
                name: name.clone(),
                source,
            });
            match running {
                Ok(r) => {
                    st.listeners.insert(name, r);
                }
                // rustls refuses a config only for an unusable provider,
                // which the binary fixes at build time; report but go on.
                Err(e) => tracing::error!(error = %e, "listener did not start"),
            }
        }
        st.applied_at = Some(now_unix());
        st.last_rejected = None;
        Ok(Applied {
            generation,
            revision: cfg.revision.clone(),
            notices,
        })
    }

    /// Compiles and swaps in a snapshot of `cfg` with the current target
    /// addresses, under the generation in `st`.
    async fn install(&self, st: &mut ControlState, cfg: Arc<GatewayConfig>, certs: CertStore) {
        // Routes with a WAF policy become existing primitives (the hop's
        // upstream, its health check, fallback and site header) here, once
        // per snapshot; without one the document compiles as it is.
        // Middlewares switched off (`disabled`) are left out first, so
        // nothing below sees them.
        let running: Arc<GatewayConfig> = match cfg.without_disabled() {
            std::borrow::Cow::Borrowed(_) => cfg.clone(),
            std::borrow::Cow::Owned(doc) => Arc::new(doc),
        };
        let compiled: Arc<GatewayConfig> = match running.with_waf_hops() {
            std::borrow::Cow::Borrowed(_) => running.clone(),
            std::borrow::Cow::Owned(doc) => Arc::new(doc),
        };
        match crate::client_cert::Asking::of(
            &compiled,
            self.plane.snapshot.clone(),
            self.plane.tls_provider.clone(),
        ) {
            Ok(asking) => self.plane.client_certs.store(asking.map(Arc::new)),
            // The routes stay: without a question they refuse everyone.
            Err(e) => {
                tracing::error!(error = %e, "client certificates cannot be asked for");
                self.plane.client_certs.store(None);
            }
        }
        let keys: Vec<_> = st.watched.iter().map(|w| w.key.clone()).collect();
        let tls = st
            .upstream_tls
            .refresh(&cfg, &keys, &self.plane.tls_provider);
        let targets = resolve::expand(&compiled, &st.resolved);
        let mut wanted = HashMap::new();
        for u in &compiled.upstreams {
            let id: Arc<str> = u.id.as_str().into();
            let checked = crate::health::Checked {
                check: u.health_check.clone(),
                tls: tls.get(&id).cloned(),
            };
            for t in targets.get(&id).into_iter().flatten() {
                wanted.insert((id.clone(), t.address.clone()), checked.clone());
            }
        }
        let health = st.health.apply(wanted).await;
        let clients = &mut st.clients;
        let snapshot = Snapshot::compile(
            st.generation,
            compiled,
            certs,
            &targets,
            &health,
            |u| {
                let timeout = Duration::from_millis(u.timeouts.connect_ms);
                let h2 = u.protocol.is_h2();
                let tls = tls.get(u.id.as_str()).cloned();
                clients
                    .entry((timeout, h2, tls.as_ref().map(tls_key)))
                    .or_insert_with(|| proxy_client(timeout, h2, tls))
                    .clone()
            },
            &self.plane.metrics,
            &self.guards,
            &self.rates,
            &self.gates,
            &st.error_files,
            &st.geoip,
            #[cfg(feature = "api-gateway")]
            st.api.as_deref(),
            #[cfg(not(feature = "api-gateway"))]
            None,
            #[cfg(feature = "ai-gateway")]
            st.ai.as_ref(),
            #[cfg(not(feature = "ai-gateway"))]
            None,
        );
        // Clients of TLS settings that are gone go with their connections.
        let live: std::collections::HashSet<usize> = tls.values().map(tls_key).collect();
        clients.retain(|(_, _, tls), _| tls.is_none_or(|t| live.contains(&t)));
        let mut snapshot = snapshot;
        // Readback, status and the modules report show the document as
        // written, not the hop's additions.
        snapshot.config = cfg;
        snapshot.challenges = self.challenges.clone();
        snapshot.access_log = self.access_log.lock().ok().and_then(|l| l.clone());
        snapshot.recent = self.recent.clone();
        snapshot.blocklist.clone_from(&st.blocklist);
        snapshot.pressure = snapshot
            .config
            .limits
            .effective_memory_shedding()
            .map(|_| self.pressure.clone());
        #[cfg(feature = "cache")]
        {
            let paused = snapshot.pressure.as_ref().is_some_and(|p| p.shedding());
            snapshot.cache = snapshot.config.cache.as_ref().map(|c| {
                let cache = self.cache_or_new();
                cache.configure(c);
                cache.pause_admission(paused);
                cache
            });
        }
        self.plane.snapshot.store(Arc::new(snapshot));
    }

    /// The document's certificates plus the ACME certificates already on
    /// disk, and the problems loading the latter.
    #[cfg(not(feature = "acme"))]
    fn with_acme_certs(&self, explicit: &CertStore, _: &GatewayConfig) -> (CertStore, Vec<String>) {
        (explicit.clone(), Vec::new())
    }

    #[cfg(feature = "acme")]
    fn with_acme_certs(
        &self,
        explicit: &CertStore,
        cfg: &GatewayConfig,
    ) -> (CertStore, Vec<String>) {
        let mut certs = explicit.clone();
        let Some(a) = &cfg.acme else {
            return (certs, Vec::new());
        };
        let stored: Vec<_> = a
            .certificates
            .iter()
            .filter_map(|c| acme::serving(a, c))
            .collect();
        let problems = certs.add_missing(&stored, &self.plane.tls_provider);
        (certs, problems)
    }

    #[cfg(feature = "acme")]
    /// Installs the ACME certificates on disk into the live snapshot, if
    /// `cfg` is still the live document.
    pub async fn reload_acme(&self, cfg: &Arc<GatewayConfig>) -> bool {
        let mut st = self.control.lock().await;
        let snap = self.plane.snapshot.load_full();
        if !Arc::ptr_eq(&snap.config, cfg) {
            return false;
        }
        let (certs, problems) = self.with_acme_certs(&st.explicit_certs, cfg);
        for p in problems {
            tracing::warn!("{p}");
        }
        self.install(&mut st, snap.config.clone(), certs).await;
        true
    }

    #[cfg(feature = "acme")]
    /// Runs one issuance task while the live document has ACME
    /// certificates; a new document wakes it.
    fn ensure_acme(&self, st: &mut ControlState, cfg: &GatewayConfig) {
        if cfg.acme.as_ref().is_none_or(|a| a.certificates.is_empty()) {
            if let Some(t) = st.acme_task.take() {
                t.abort();
            }
            // What was failing stays remembered for when it comes back.
            self.acme_backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(&[]);
            if let Ok(mut s) = self.acme_status.lock() {
                s.clear();
            }
            self.plane.metrics.set_acme(&[]);
            return;
        }
        if st.acme_task.as_ref().is_some_and(|t| !t.is_finished()) {
            self.acme_wake.notify_one();
            return;
        }
        let me = self.me.clone();
        let wake = self.acme_wake.clone();
        st.acme_task = Some(tokio::spawn(async move {
            let mut account: Option<(String, Option<PathBuf>, instant_acme::Account)> = None;
            loop {
                let Some(gw) = me.upgrade() else { return };
                let wait = gw.acme_pass(&mut account).await;
                drop(gw);
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = wake.notified() => {}
                }
            }
        }));
    }

    #[cfg(feature = "acme")]
    /// Issues every certificate that is due and not backing off, then
    /// returns how long to sleep before the next one is due. A
    /// certificate from a label source also waits while those sources'
    /// orders of the hour are spent.
    async fn acme_pass(
        &self,
        account: &mut Option<(String, Option<PathBuf>, instant_acme::Account)>,
    ) -> Duration {
        let cfg = self.plane.snapshot.load().config.clone();
        let Some(a) = cfg.acme.as_ref() else {
            return acme::MAX_SLEEP;
        };
        // Never held across an await.
        let backoff = || self.acme_backoff.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<String> = a.certificates.iter().map(acme::backoff_key).collect();
        backoff().retain(&keys.iter().map(String::as_str).collect::<Vec<_>>());
        let mut next_wake = SystemTime::now() + acme::MAX_SLEEP;
        let mut statuses = Vec::with_capacity(a.certificates.len());
        for (c, key) in a.certificates.iter().zip(&keys) {
            // A certificate stored by an earlier build gets the configured
            // directory recorded when its chain is trusted; an untrusted
            // one (staging) is left unknown and so ordered again.
            if let Err(e) =
                acme::record_directory(a, c, &self.plane.tls_provider, SystemTime::now())
            {
                tracing::warn!(certificate = %c.name, error = %e, "ACME directory of a stored certificate was not recorded");
            }
            let now = SystemTime::now();
            // An operator's "renew now" overrides the schedule and a
            // back-off wait once. It is struck off when its order starts, so
            // a pass that starts over before that finds it again.
            let forced = self.acme_force.lock().is_ok_and(|f| f.contains(&c.name));
            let due = forced || acme::renew_at(a, c).is_none_or(|t| t <= now);
            let waiting = !forced && backoff().next(key).is_some_and(|t| t > now);
            let mut held_until = None;
            if due && !waiting {
                if !Arc::ptr_eq(&self.plane.snapshot.load().config, &cfg) {
                    // A new document: start over with it.
                    return Duration::ZERO;
                }
                if forced && let Ok(mut f) = self.acme_force.lock() {
                    f.remove(&c.name);
                }
                let from_labels = self
                    .label_certificates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&c.name);
                if from_labels {
                    let mut orders = self.label_orders.lock().unwrap_or_else(|e| e.into_inner());
                    // The certificate's name is its source: a label
                    // source names each certificate after its service.
                    if forced {
                        orders.record(&c.name, now);
                    } else if let Err(free_at) = orders.take(&c.name, now) {
                        held_until = Some(free_at);
                    }
                }
            }
            if let Some(free_at) = held_until {
                tracing::warn!(
                    certificate = %c.name,
                    limit = acme::LABEL_ORDERS_PER_WINDOW,
                    limit_per_source = acme::LABEL_ORDERS_PER_SOURCE,
                    retry_at_unix = acme::unix(free_at),
                    "ACME order waits: the orders of this hour, the source's own or all label sources', are spent"
                );
                next_wake = next_wake.min(free_at);
            } else if due && !waiting {
                tracing::info!(certificate = %c.name, hosts = ?c.hosts, "requesting ACME certificate");
                match self.acme_issue(a, c, account).await {
                    Ok(()) => {
                        backoff().succeeded(key);
                        tracing::info!(certificate = %c.name, "ACME certificate issued");
                        self.reload_acme(&cfg).await;
                    }
                    Err(e) => {
                        let at = backoff().failed(key, SystemTime::now(), e.clone());
                        tracing::warn!(certificate = %c.name, error = %e, retry_at_unix = acme::unix(at), "ACME certificate request failed");
                    }
                }
            }
            let renew = acme::renew_at(a, c);
            let retry = backoff().next(key);
            for t in [renew, retry].into_iter().flatten() {
                next_wake = next_wake.min(t);
            }
            let not_after = acme::stored(a, c)
                .and_then(|e| std::fs::read(e.cert_path).ok())
                .and_then(|pem| acme::not_after(&pem))
                .map(acme::unix);
            let error = backoff().error(key).map(str::to_owned);
            let issued_by = acme::issued_by_shown(a, c);
            statuses.push(acme::AcmeStatus {
                name: c.name.clone(),
                hosts: c.hosts.clone(),
                state: match (&error, not_after) {
                    (Some(_), _) => "failing",
                    (None, Some(_)) if acme::from_another_directory(a, c) => "reorder_pending",
                    (None, Some(_)) => "valid",
                    (None, None) => "pending",
                },
                issued_by,
                not_after_unix: not_after,
                last_error: error,
                next_attempt_unix: retry.map(acme::unix),
            });
        }
        self.plane.metrics.set_acme(
            &statuses
                .iter()
                .map(|s| crate::metrics::AcmeGauge {
                    name: s.name.clone(),
                    not_after_unix: s.not_after_unix,
                    failing: s.last_error.is_some(),
                })
                .collect::<Vec<_>>(),
        );
        if let Ok(mut s) = self.acme_status.lock() {
            *s = statuses;
        }
        next_wake
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO)
            .max(Duration::from_secs(1))
    }

    #[cfg(feature = "acme")]
    async fn acme_issue(
        &self,
        a: &ployrix_gateway_config::Acme,
        c: &ployrix_gateway_config::AcmeCertificate,
        account: &mut Option<(String, Option<PathBuf>, instant_acme::Account)>,
    ) -> Result<(), String> {
        let current = account
            .as_ref()
            .filter(|(url, bundle, _)| {
                acme::same_directory(url, &a.directory_url) && *bundle == a.ca_bundle
            })
            .map(|x| x.2.clone());
        let acct = match current {
            Some(acct) => acct,
            None => {
                let acct = tokio::time::timeout(ACME_ACCOUNT_TIMEOUT, acme::account(a))
                    .await
                    .map_err(|_| "ACME account: timed out".to_owned())??;
                *account = Some((a.directory_url.clone(), a.ca_bundle.clone(), acct.clone()));
                acct
            }
        };
        tokio::time::timeout(
            ACME_ORDER_TIMEOUT,
            acme::issue(a, &acct, c, &self.challenges),
        )
        .await
        .map_err(|_| "ACME order: timed out".to_owned())?
    }

    /// Keeps one background task re-resolving target names while the live
    /// document has any.
    /// Loads the saved quota counters once, then keeps a task that writes
    /// them every `flush_seconds` while the document asks for it (and the
    /// process has a state directory).
    #[cfg(feature = "api-gateway")]
    fn ensure_quota_flusher(&self, api: Option<&crate::api_gateway::ApiRuntime>) {
        let mut slot = self.quota_flusher.lock().unwrap_or_else(|e| e.into_inner());
        let wanted = self
            .state_dir
            .as_ref()
            .zip(api.filter(|a| a.quota_settings.persist));
        let Some((dir, api)) = wanted else {
            if let Some(t) = slot.take() {
                t.abort();
            }
            return;
        };
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let quotas = self.api_shared.quotas.clone();
        let dir = dir.clone();
        let me = self.me.clone();
        let first = api.quota_settings.flush_seconds;
        *slot = Some(tokio::spawn(async move {
            let mut wait = first;
            loop {
                tokio::time::sleep(Duration::from_secs(wait.into())).await;
                let Some(gw) = me.upgrade() else { return };
                wait = gw.api_shared_flush_seconds().unwrap_or(first);
                drop(gw);
                let (q, d) = (quotas.clone(), dir.clone());
                match tokio::task::spawn_blocking(move || {
                    q.save(&d, crate::api_gateway::now_unix())
                })
                .await
                {
                    Ok(Err(e)) => tracing::warn!("saving API quota counters failed: {e}"),
                    Err(e) => tracing::warn!("saving API quota counters failed: {e}"),
                    Ok(Ok(_)) => {}
                }
            }
        }));
    }

    #[cfg(feature = "api-gateway")]
    fn api_shared_flush_seconds(&self) -> Option<u32> {
        self.plane
            .snapshot
            .load()
            .config
            .api_gateway
            .as_ref()
            .map(|a| a.quotas.flush_seconds)
    }

    #[cfg(feature = "ai-gateway")]
    fn ensure_ai_flusher(&self, ai: Option<&crate::ai_gateway::AiRuntime>) {
        let mut slot = self.ai_flusher.lock().unwrap_or_else(|e| e.into_inner());
        let Some((dir, ai)) = self.state_dir.as_ref().zip(ai.filter(|a| a.persist)) else {
            if let Some(t) = slot.take() {
                t.abort();
            }
            return;
        };
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let budgets = self.ai_shared.budgets.clone();
        let dir = dir.clone();
        let me = self.me.clone();
        let first = ai.flush_seconds;
        *slot = Some(tokio::spawn(async move {
            let mut wait = first;
            loop {
                tokio::time::sleep(Duration::from_secs(wait.into())).await;
                let Some(gw) = me.upgrade() else { return };
                wait = gw.ai_shared.runtime().map_or(first, |r| r.flush_seconds);
                drop(gw);
                let (b, d) = (budgets.clone(), dir.clone());
                match tokio::task::spawn_blocking(move || {
                    b.save(&d, crate::api_gateway::now_unix())
                })
                .await
                {
                    Ok(Err(e)) => tracing::warn!("saving AI spend failed: {e}"),
                    Err(e) => tracing::warn!("saving AI spend failed: {e}"),
                    Ok(Ok(_)) => {}
                }
            }
        }));
    }

    /// Writes the AI spend now (shutdown), when it is persisted.
    #[cfg(feature = "ai-gateway")]
    pub async fn save_ai_budgets(&self) {
        let persist = self.ai_shared.runtime().is_some_and(|r| r.persist);
        let Some(dir) = self.state_dir.clone().filter(|_| persist) else {
            return;
        };
        let b = self.ai_shared.budgets.clone();
        match tokio::task::spawn_blocking(move || b.save(&dir, crate::api_gateway::now_unix()))
            .await
        {
            Ok(Err(e)) => tracing::warn!("saving AI spend failed: {e}"),
            Err(e) => tracing::warn!("saving AI spend failed: {e}"),
            Ok(Ok(_)) => {}
        }
    }

    /// The AI Gateway's spend counters, analytics and providers.
    #[cfg(feature = "ai-gateway")]
    pub fn ai_shared(&self) -> &crate::ai_gateway::AiShared {
        &self.ai_shared
    }

    /// Writes the quota counters now (shutdown), when they are persisted.
    #[cfg(feature = "api-gateway")]
    pub async fn save_quotas(&self) {
        let persist = self
            .plane
            .snapshot
            .load()
            .config
            .api_gateway
            .as_ref()
            .is_some_and(|a| a.quotas.persist);
        let Some(dir) = self.state_dir.clone().filter(|_| persist) else {
            return;
        };
        let q = self.api_shared.quotas.clone();
        match tokio::task::spawn_blocking(move || q.save(&dir, crate::api_gateway::now_unix()))
            .await
        {
            Ok(Err(e)) => tracing::warn!("saving API quota counters failed: {e}"),
            Err(e) => tracing::warn!("saving API quota counters failed: {e}"),
            Ok(Ok(_)) => {}
        }
    }

    /// Counts what other gateways let through and says what this one did
    /// (`POST /shared-usage`). Looks through the counters: for a blocking
    /// thread.
    pub fn exchange_usage(
        &self,
        ask: &ployrix_gateway_config::shared_usage::Ask,
    ) -> ployrix_gateway_config::shared_usage::Answer {
        self.shared_usage.answer(
            ask,
            #[cfg(feature = "api-gateway")]
            &self.api_shared.quotas,
            |incoming, x, out| {
                let max = ployrix_gateway_config::shared_usage::MAX_ENTRIES;
                let more = self.rates.exchange(incoming, x, out, max);
                #[cfg(feature = "api-gateway")]
                let more = self.api_shared.exchange_limits(incoming, x, out, max) | more;
                more
            },
        )
    }

    /// How long ago a panel exchanged counts with this gateway; `None`:
    /// not since it started.
    pub fn usage_shared_since(&self) -> Option<Duration> {
        self.shared_usage.since()
    }

    /// The `api_gateway` module's shared state (analytics, quotas,
    /// introspection and OIDC clients).
    #[cfg(feature = "api-gateway")]
    pub fn api_shared(&self) -> &crate::api_gateway::Shared {
        &self.api_shared
    }

    /// Runs the memory sampler while `limits.memory_shedding` is on, with
    /// the document's settings (restarted when they change).
    fn ensure_memory_sampler(&self, st: &mut ControlState, cfg: &GatewayConfig) {
        let wanted = cfg.limits.effective_memory_shedding();
        if let Some((running, task)) = &st.memory_task
            && Some(running) == wanted.as_ref()
            && !task.is_finished()
        {
            return;
        }
        if let Some((_, task)) = st.memory_task.take() {
            task.abort();
        }
        let Some(settings) = wanted else {
            self.pressure.clear();
            self.plane.metrics.memory_shedding(false);
            #[cfg(feature = "cache")]
            if let Some(c) = self.cache_handle() {
                c.pause_admission(false);
            }
            return;
        };
        let me = self.me.clone();
        let source = crate::memory::SystemSource::new(settings.limit_bytes);
        let task = tokio::spawn(crate::memory::sample(
            Box::new(source),
            settings.clone(),
            self.pressure.clone(),
            self.plane.metrics.clone(),
            move |on| {
                #[cfg(feature = "cache")]
                if let Some(c) = me.upgrade().and_then(|gw| gw.cache_handle()) {
                    c.pause_admission(on);
                }
                #[cfg(not(feature = "cache"))]
                let _ = (&me, on);
            },
        ));
        st.memory_task = Some((settings, task));
    }

    /// Memory shedding's state, for status and tests.
    pub fn memory_pressure(&self) -> &Arc<crate::memory::Pressure> {
        &self.pressure
    }

    fn ensure_cert_watch(&self, st: &mut ControlState, cfg: &GatewayConfig) {
        if certificate_files(cfg).is_empty() || cfg.certificate_watch_interval_ms == 0 {
            if let Some(t) = st.cert_watch_task.take() {
                t.abort();
            }
            return;
        }
        if st
            .cert_watch_task
            .as_ref()
            .is_some_and(|t| !t.is_finished())
        {
            return;
        }
        let me = self.me.clone();
        st.cert_watch_task = Some(tokio::spawn(async move {
            loop {
                let Some(gw) = me.upgrade() else { return };
                let wait = gw
                    .plane
                    .snapshot
                    .load()
                    .config
                    .certificate_watch_interval_ms;
                drop(gw);
                tokio::time::sleep(Duration::from_millis(wait.max(1_000))).await;
                let Some(gw) = me.upgrade() else { return };
                gw.check_certificate_files().await;
            }
        }));
    }

    /// Looks at the files of the document's certificates and of those shown
    /// to applications, and uses the changed ones that load; a pair that does not load is reported and the
    /// loaded certificate kept. Returns whether a certificate was
    /// replaced. The generation stays: the document did not change.
    pub async fn check_certificate_files(&self) -> bool {
        // File work runs without the control lock and off the async
        // workers; the result is dropped if a document was applied
        // meanwhile.
        let (snap, files, items) = {
            let st = self.control.lock().await;
            let snap = self.plane.snapshot.load_full();
            let files = certificate_files(&snap.config);
            if st.watched.len() != files.len() {
                return false;
            }
            let items: Vec<_> = files
                .iter()
                .cloned()
                .zip(st.watched.iter().map(|w| w.stamp))
                .collect();
            (snap, files, items)
        };
        if items.is_empty() {
            return false;
        }
        let provider = self.plane.tls_provider.clone();
        let Ok(changes) =
            tokio::task::spawn_blocking(move || crate::cert_watch::look(&items, &provider)).await
        else {
            return false;
        };
        let mut st = self.control.lock().await;
        if !Arc::ptr_eq(&self.plane.snapshot.load().config, &snap.config) {
            return false;
        }
        let mut reloaded = false;
        for ((change, w), c) in changes.into_iter().zip(st.watched.iter_mut()).zip(&files) {
            match change {
                crate::cert_watch::Change::Unchanged => {
                    // (It answers again, and nothing has changed.)
                    if (w.problem.as_ref()).is_some_and(|(e, _)| e == crate::cert_watch::SILENT) {
                        tracing::info!(certificate = %c.name, "the storage of the certificate files answers again");
                        w.problem = None;
                    }
                }
                crate::cert_watch::Change::Silent if w.problem.is_none() => {
                    let why = crate::cert_watch::SILENT;
                    tracing::warn!(certificate = %c.name, "{why}; the loaded certificate is kept");
                    w.problem = Some((why.to_owned(), now_unix()));
                }
                crate::cert_watch::Change::Silent => {}
                crate::cert_watch::Change::Reloaded(stamp, key) => {
                    tracing::info!(certificate = %c.name, "certificate files changed; new connections get the new certificate");
                    self.plane.metrics.cert_file_reload(true);
                    *w = crate::cert_watch::Watched {
                        stamp,
                        key,
                        problem: None,
                    };
                    reloaded = true;
                }
                crate::cert_watch::Change::Refused(stamp, why) => {
                    tracing::warn!(certificate = %c.name, error = %why, "changed certificate files do not load; the loaded certificate is kept");
                    self.plane.metrics.cert_file_reload(false);
                    w.stamp = stamp;
                    w.problem = Some((why, now_unix()));
                }
            }
        }
        let failing: Vec<&str> = st
            .watched
            .iter()
            .zip(&files)
            .filter(|(w, _)| w.problem.is_some())
            .map(|(_, c)| c.name.as_str())
            .collect();
        self.plane.metrics.set_cert_file_failing(&failing);
        if reloaded {
            let keys: Vec<_> = st.watched.iter().map(|w| w.key.clone()).collect();
            let explicit = CertStore::from_keys(&files, &keys);
            let (certs, problems) = self.with_acme_certs(&explicit, &snap.config);
            for p in problems {
                tracing::warn!("{p}");
            }
            st.explicit_certs = explicit;
            self.install(&mut st, snap.config.clone(), certs).await;
        }
        reloaded
    }

    fn ensure_refresher(&self, st: &mut ControlState, cfg: &GatewayConfig) {
        if cfg.target_names().is_empty() {
            if let Some(t) = st.refresher.take() {
                t.abort();
            }
            return;
        }
        if st.refresher.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let me = self.me.clone();
        st.refresher = Some(tokio::spawn(async move {
            loop {
                let Some(gw) = me.upgrade() else { return };
                let wait = gw.plane.snapshot.load().config.resolver.refresh_ms;
                drop(gw);
                tokio::time::sleep(Duration::from_millis(wait)).await;
                let Some(gw) = me.upgrade() else { return };
                gw.refresh_targets().await;
            }
        }));
    }

    /// Resolves the live document's target names again and swaps in a new
    /// snapshot if any address changed. Returns whether it did. The
    /// generation stays: the document did not change.
    pub async fn refresh_targets(&self) -> bool {
        // Lookups run without the control lock, so a slow resolver never
        // holds up an apply; the result is dropped if a document was
        // applied meanwhile.
        let (snap, previous, failures) = {
            let st = self.control.lock().await;
            let snap = self.plane.snapshot.load_full();
            (snap, st.resolved.clone(), st.resolve_failures.clone())
        };
        if snap.config.target_names().is_empty() {
            return false;
        }
        let pass = resolve::resolve_all(&snap.config, &self.lookup, &previous, &failures).await;
        let mut st = self.control.lock().await;
        // (Anew: a certificate may have been renewed since.)
        let before = snap;
        let snap = self.plane.snapshot.load_full();
        if !Arc::ptr_eq(&snap.config, &before.config) {
            return false;
        }
        st.resolve_failures = pass.failures;
        if pass.problems != st.resolve_problems {
            for p in &pass.problems {
                tracing::warn!("{p}");
            }
            st.resolve_problems = pass.problems;
        }
        if pass.resolved == st.resolved {
            return false;
        }
        st.resolved = pass.resolved;
        self.install(&mut st, snap.config.clone(), snap.certs.clone())
            .await;
        tracing::info!("target addresses changed; routing updated");
        true
    }

    /// Loads the last known good document from the state directory. A
    /// build without a module the document uses (it was stored by a build
    /// that had it) gets the document without those parts, and their list.
    pub fn read_lkg(&self) -> Option<Result<StoredConfig, String>> {
        let path = self.state_dir.as_ref()?.join(LKG_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => Some(
                GatewayConfig::from_stored_json(&bytes)
                    .map(|(config, left_out)| StoredConfig { config, left_out })
                    .map_err(|e| e.to_string()),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Err(format!("cannot read {}: {e}", path.display()))),
        }
    }

    pub async fn status(&self) -> Status {
        let st = self.control.lock().await;
        let snap = self.plane.snapshot.load_full();
        let mut listeners: Vec<ListenerStatus> = st
            .listeners
            .values()
            .map(|l| ListenerStatus {
                name: l.spec.name.clone(),
                address: l.local_addr,
            })
            .collect();
        listeners.sort_by(|a, b| a.name.cmp(&b.name));
        let mut upstreams: Vec<UpstreamStatus> = snap
            .upstreams
            .values()
            .map(|u| upstream_status(u))
            .collect();
        upstreams.sort_by(|a, b| a.id.cmp(&b.id));
        #[cfg_attr(not(feature = "hosting"), allow(unused_mut))]
        let mut status = Status {
            node_id: self.node_id.get().cloned(),
            generation: st.generation,
            revision: snap.config.revision.clone(),
            applied_at_unix: st.applied_at,
            last_rejected: st.last_rejected.clone(),
            sequence: st.pushed.sequence,
            config_digest: st.pushed.digest.clone(),
            content_dir: self.content.get().map(|c| c.dir().to_path_buf()),
            listeners,
            routes: snap.config.routes.len(),
            certificates: snap.config.certificates.len(),
            acme: self
                .acme_status
                .lock()
                .map(|s| s.clone())
                .unwrap_or_default(),
            upstreams,
            open_connections: self.plane.tracker.open(),
            #[cfg(feature = "cache")]
            cache: snap.cache.as_ref().map(|c| CacheStatus {
                memory_bytes: c.bytes(),
                disk_bytes: c.disk_bytes(),
                hosts: c.host_stats(None, None),
            }),
            #[cfg(not(feature = "cache"))]
            cache: None,
            certificate_problems: st
                .watched
                .iter()
                .zip(certificate_files(&snap.config))
                .filter_map(|(w, c)| {
                    w.problem
                        .as_ref()
                        .map(|(e, at)| crate::cert_watch::CertFileProblem {
                            name: c.name,
                            error: e.clone(),
                            at_unix: *at,
                        })
                })
                .collect(),
            #[cfg(feature = "hosting")]
            folder_problems: Vec::new(),
            left_out: st
                .left_out
                .iter()
                .take(MAX_LEFT_OUT_LISTED)
                .cloned()
                .collect(),
            left_out_total: st.left_out.len(),
        };
        // (Folders can take a moment to answer: others may go on meanwhile.)
        drop(st);
        #[cfg(feature = "hosting")]
        {
            status.folder_problems = crate::folders::problems(&snap.config).await;
        }
        status
    }

    /// The targets an upstream uses in the live snapshot. Reads the
    /// snapshot only; never waits for an apply in progress.
    pub fn upstream_status(&self, id: &str) -> Option<UpstreamReadback> {
        let snap = self.plane.snapshot.load();
        let u = snap.upstreams.get(id)?;
        Some(UpstreamReadback {
            generation: snap.generation,
            revision: snap.config.revision.clone(),
            upstream: upstream_status(u),
        })
    }

    /// Local address of a running listener (useful with port 0 in tests).
    /// The UDP address a listener serves HTTP/3 on.
    pub async fn http3_addr(&self, name: &str) -> Option<SocketAddr> {
        self.control
            .lock()
            .await
            .listeners
            .get(name)
            .and_then(RunningListener::h3_addr)
    }

    pub async fn listener_addr(&self, name: &str) -> Option<SocketAddr> {
        self.control
            .lock()
            .await
            .listeners
            .get(name)
            .map(|l| l.local_addr)
    }

    /// Stops accepting everywhere, asks open connections to finish their
    /// in-flight requests, and waits up to `grace` for them. What has been
    /// counted is saved meanwhile, and no longer waited for than that: a
    /// disk may not answer.
    pub async fn drain(&self, grace: Duration) -> bool {
        const SAVED_WITHIN: Duration = Duration::from_secs(5);
        let _ = self.drain.send(true);
        #[cfg(feature = "cache")]
        if let Some(b) = self
            .background
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            b.stop();
        }
        let (_, idle) = tokio::join!(
            self.save_counters(grace.max(SAVED_WITHIN)),
            tokio::time::timeout(grace, self.plane.tracker.wait_idle()),
        );
        idle.is_ok()
    }

    /// Ends the connections that are still open on the workers, for
    /// `limit` at most; whether all have ended. For the end of the process,
    /// after [`Self::drain`]: see [`crate::connection_workers::Workers::end`].
    /// What requests have cost that ended since then is saved too, for which
    /// a disk has a second.
    pub async fn close_connections(&self, limit: Duration) -> bool {
        let ended = self.plane.workers.end(limit).await;
        self.save_counters(Duration::from_secs(1)).await;
        ended
    }

    /// Writes the counters of quotas and budgets where they have changed, and
    /// waits `limit` at most: a disk may not answer.
    async fn save_counters(&self, limit: Duration) {
        let save = async {
            #[cfg(feature = "api-gateway")]
            self.save_quotas().await;
            #[cfg(feature = "ai-gateway")]
            self.save_ai_budgets().await;
        };
        if tokio::time::timeout(limit, save).await.is_err() {
            tracing::warn!("the counters of quotas and budgets could not be saved in time");
        }
    }
}

fn upstream_status(u: &crate::snapshot::UpstreamRt) -> UpstreamStatus {
    let now = crate::health::now_ms();
    UpstreamStatus {
        id: u.id.to_string(),
        targets: u
            .balancer
            .endpoints()
            .iter()
            .map(|e| TargetStatus {
                address: e.address.clone(),
                name: e.name.as_deref().map(str::to_owned),
                healthy: e.health.is_healthy(),
                health: target_health(
                    u.health_checked,
                    e.health.is_healthy(),
                    e.health.is_ejected(),
                ),
                responses: e.health.responses().into(),
                check_error: e.health.check_error(),
                answers_in_ms: e
                    .health
                    .recent(now)
                    .and_then(crate::health::Recent::ms)
                    .map(|ms| ms.round() as u32),
                starting: e.health.share(now) < crate::health::FULL_SHARE,
            })
            .collect(),
    }
}

/// The word for a target's state ([`TargetStatus::health`]). A failed
/// health check comes first; then failures seen on real requests (the
/// passive breaker), which is all there is to go on without a check.
fn target_health(checked: bool, healthy: bool, ejected: bool) -> &'static str {
    match (healthy, ejected, checked) {
        (false, _, _) => "unhealthy",
        (true, true, _) => "failing",
        (true, false, true) => "healthy",
        (true, false, false) => "unchecked",
    }
}

/// Tells two TLS sides apart while both are held.
fn tls_key(t: &Arc<crate::upstream_tls::UpstreamTls>) -> usize {
    Arc::as_ptr(t) as usize
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Writes the document next to the target, syncs it, then renames it over
/// the previous one, so a crash leaves either the old or the new file.
fn persist_lkg(dir: &Path, cfg: &GatewayConfig) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(std::io::Error::other)?;
    write_state(dir, LKG_FILE, &bytes)
}

fn persist_pushed(dir: &Path, p: &Pushed) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(p).map_err(std::io::Error::other)?;
    write_state(dir, PUSHED_FILE, &bytes)
}

/// The saved [`Pushed`]; nothing (with a warning) when unreadable.
fn read_pushed(dir: &Path) -> Pushed {
    let path = dir.join(PUSHED_FILE);
    match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!(file = %path.display(), error = %e, "ignoring an unreadable pushed-sequence file");
            Pushed::default()
        }),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(file = %path.display(), error = %e, "cannot read the pushed-sequence file; a push is not checked against the sequence it holds");
            }
            Pushed::default()
        }
    }
}

/// Writes `name` in `dir` atomically (temporary file, fsync, rename), 0600.
fn write_state(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()
}

/// Whether two listener entries describe the same socket. Trust settings
/// are read from the snapshot per connection, so changing them never
/// rebinds the port.
fn same_socket(a: &Listener, b: &Listener) -> bool {
    a.name == b.name && a.address == b.address && a.protocol == b.protocol
}

#[cfg(all(test, unix))]
mod state_file_tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// Threat T20: what the state directory holds is the owner's alone, also
    /// when an older file was readable by all, and a planted link is
    /// replaced instead of followed.
    #[test]
    fn state_files_are_the_owners_alone_and_links_are_not_followed() {
        let dir = std::env::temp_dir().join(format!("pgw-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "untouched").expect("write");
        let mode = |p: &std::path::Path| {
            std::fs::symlink_metadata(p)
                .expect("there")
                .permissions()
                .mode()
                & 0o777
        };
        let lkg = dir.join(super::LKG_FILE);
        std::fs::write(&lkg, "old").expect("write");
        std::fs::set_permissions(&lkg, std::fs::Permissions::from_mode(0o666)).expect("mode");
        super::write_state(&dir, super::LKG_FILE, b"new").expect("state");
        assert_eq!(mode(&lkg), 0o600);
        let tmp = dir.join(format!(
            ".{}.{}.tmp",
            super::PUSHED_FILE,
            std::process::id()
        ));
        symlink(&elsewhere, &tmp).expect("link");
        symlink(&elsewhere, dir.join(super::PUSHED_FILE)).expect("link");
        super::write_state(&dir, super::PUSHED_FILE, b"new").expect("state");
        assert_eq!(mode(&dir.join(super::PUSHED_FILE)), 0o600);
        assert_eq!(std::fs::read(&elsewhere).expect("read"), b"untouched");
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}

#[cfg(test)]
mod target_health_tests {
    use super::target_health;

    #[test]
    fn a_target_nothing_checks_is_unchecked_not_healthy() {
        assert_eq!(target_health(false, true, false), "unchecked");
        assert_eq!(target_health(true, true, false), "healthy");
        assert_eq!(target_health(true, false, false), "unhealthy");
        // Failures on real requests are all there is without a check.
        assert_eq!(target_health(false, true, true), "failing");
        assert_eq!(target_health(true, true, true), "failing");
    }

    /// The installer decides whether the gateway routes to the panel from
    /// `GET /upstreams/<id>` and tests that decision on a captured answer
    /// (`crates/installer/src/testdata/panel_upstream_readback.json`). This
    /// keeps that file what the real readback type serializes to: the
    /// upstream is flattened, so `targets` is at the top.
    #[test]
    fn the_installers_captured_readback_is_what_the_gateway_sends() {
        use super::{ResponseCounts, TargetStatus, UpstreamReadback, UpstreamStatus};
        use crate::endpoint::EndpointAddr;
        let target =
            |address: EndpointAddr, health: &'static str, responses: [u64; 5]| TargetStatus {
                address,
                name: None,
                healthy: health != "unhealthy",
                health,
                responses: ResponseCounts::from(responses),
                check_error: None,
                answers_in_ms: None,
                starting: false,
            };
        let tcp = |port: u16| EndpointAddr::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
        let real = UpstreamReadback {
            generation: 3,
            revision: Some("installer".into()),
            upstream: UpstreamStatus {
                id: "ployrix-admin-panel".into(),
                targets: vec![
                    target(
                        EndpointAddr::unix(std::path::Path::new(
                            "/run/ployrix-gateway-admin/panel.sock",
                        ))
                        .expect("unix"),
                        target_health(true, true, false),
                        [0, 12, 0, 0, 0],
                    ),
                    target(tcp(9443), target_health(false, true, false), [0; 5]),
                    target(tcp(9444), target_health(false, true, true), [0, 0, 0, 0, 7]),
                    target(tcp(9445), target_health(true, false, false), [0; 5]),
                ],
            },
        };
        let captured: serde_json::Value = serde_json::from_str(include_str!(
            "../../installer/src/testdata/panel_upstream_readback.json"
        ))
        .expect("json");
        assert_eq!(serde_json::to_value(&real).expect("json"), captured);
    }
}
