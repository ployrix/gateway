//! Watches a cluster and keeps a gateway in step with its Gateway API
//! objects (feature `controller`).
//!
//! One loop: wait until every watched kind has been listed once, then on
//! each change (coalesced) take a snapshot, write the referenced TLS
//! Secrets to files, translate, hand the document to the gateway, and
//! write status back. A certificate the gateway cannot load is left out
//! and the rest is applied again, so one bad Secret never blocks the
//! others. Nothing is applied before the first full listing, so a restart
//! never serves a partial view of the cluster.
//!
//! Several gateway replicas may run this at once: each applies the same
//! document to itself, and since translation is deterministic they write
//! the same status (a write is skipped when the status is already right).

pub use {k8s_openapi, kube};

use crate::model::*;
use crate::translate::{self, Condition, Key, Options, RouteKind, RouteParentStatus, Translation};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{Namespace, Secret, Service as K8sService};
use k8s_openapi::api::discovery::v1::EndpointSlice as K8sSlice;
use kube::api::{ApiResource, DynamicObject, GroupVersionKind, ListParams, Patch, PatchParams};
use kube::runtime::reflector::{self, Store, store::Writer};
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Api, Client, Resource};
use ployrix_gateway_config as gc;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::hash::Hash;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// Changes arriving within this window are handled together.
const COALESCE: Duration = Duration::from_millis(250);
/// At most this many certificates are left out before giving up on a
/// round (each exclusion needs one more apply).
const MAX_EXCLUSIONS: usize = 64;
/// One TLS Secret's certificate chain and key.
const MAX_SECRET_BYTES: usize = 256 * 1024;
/// All written certificates together (the state directory is often a
/// memory-backed volume).
const MAX_TOTAL_SECRET_BYTES: usize = 32 * 1024 * 1024;

/// Why the gateway refused a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyFailure {
    /// The named certificate could not be loaded.
    Certificate(String),
    Other(String),
}

/// The gateway the controller drives.
pub trait Applier: Send + Sync {
    fn apply(
        &self,
        config: gc::GatewayConfig,
    ) -> impl Future<Output = Result<(), ApplyFailure>> + Send;
    /// Whether the gateway would load this certificate and key: checked
    /// before applying, so every bad Secret is left out at once.
    fn certificate_ok(&self, files: &CertFiles) -> bool;
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub options: Options,
    /// Certificates and keys of referenced TLS Secrets are written below
    /// `<state_dir>/kubernetes-tls` (directories 0700, files 0600).
    pub state_dir: PathBuf,
    /// Write status to GatewayClasses, Gateways and routes.
    pub write_status: bool,
    /// How long the first listing of everything watched may take: [`run`]
    /// gives up after it ([`START_LIMIT`]).
    pub start_limit: Duration,
}

/// Time for the cluster's first full listing. Generous for a large
/// cluster; an API server that never answers, or a listing the service
/// account may not make, does not get better by waiting longer.
pub const START_LIMIT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "Gateway API resource {0} is not served by this cluster (are the Gateway API CRDs installed?)"
    )]
    MissingCrd(String),
    #[error("Kubernetes API: {0}")]
    Kube(#[from] kube::Error),
    #[error(
        "the cluster was not listed within {limit:?}; still missing: {missing} (does the API server answer, and may the service account list and watch these?)"
    )]
    NotListed { missing: String, limit: Duration },
    #[error("{0}")]
    Io(String),
}

const GROUP: &str = translate::GROUP;

/// Gateway API kinds: (kind, version, namespaced, required).
const KINDS: [(&str, &str, bool, bool); 7] = [
    ("GatewayClass", "v1", false, true),
    ("Gateway", "v1", true, true),
    ("HTTPRoute", "v1", true, true),
    ("GRPCRoute", "v1", true, false),
    ("ReferenceGrant", "v1beta1", true, false),
    ("TLSRoute", "v1alpha2", true, false),
    ("TCPRoute", "v1alpha2", true, false),
];

fn resource(kind: &str, version: &str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(GROUP, version, kind))
}

struct Watched {
    dynamic: BTreeMap<&'static str, (ApiResource, Store<DynamicObject>)>,
    services: Store<K8sService>,
    slices: Store<K8sSlice>,
    secrets: Store<Secret>,
    namespaces: Store<Namespace>,
}

fn watch<K>(
    api: Api<K>,
    cfg: watcher::Config,
    dyntype: K::DynamicType,
    changed: &Arc<Notify>,
    tasks: &mut tokio::task::JoinSet<()>,
    what: &'static str,
) -> Store<K>
where
    K: Resource + Clone + serde::de::DeserializeOwned + Debug + Send + Sync + 'static,
    K::DynamicType: Eq + Hash + Clone + Send + Sync,
{
    let writer = Writer::new(dyntype);
    let reader = writer.as_reader();
    let changed = changed.clone();
    let stream = reflector::reflector(writer, watcher(api, cfg).default_backoff());
    tasks.spawn(async move {
        stream
            .for_each(|event| {
                match event {
                    Ok(_) => changed.notify_one(),
                    Err(e) => tracing::warn!(kind = what, error = %e, "watch failed; retrying"),
                }
                std::future::ready(())
            })
            .await;
    });
    reader
}

/// Whether the first listing behind `store` was complete by `deadline`.
async fn listed<K>(store: &Store<K>, deadline: tokio::time::Instant) -> bool
where
    K: Resource + Clone + 'static,
    K::DynamicType: Eq + Hash + Clone,
{
    matches!(
        tokio::time::timeout_at(deadline, store.wait_until_ready()).await,
        Ok(Ok(()))
    )
}

/// A client from the in-cluster service account, else the kubeconfig.
pub async fn client() -> Result<Client, Error> {
    Ok(Client::try_default().await?)
}

/// A client from a kubeconfig file (its current context).
pub async fn client_from(path: &Path) -> Result<Client, Error> {
    let kc = kube::config::Kubeconfig::read_from(path)
        .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    let config =
        kube::Config::from_custom_kubeconfig(kc, &kube::config::KubeConfigOptions::default())
            .await
            .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    Ok(Client::try_from(config)?)
}

/// Runs until the process ends. Returns early only when a required
/// Gateway API resource is missing, the API cannot be reached at start, or
/// the first listing is not complete within [`Settings::start_limit`]; its
/// watches have ended then, so it can be called again.
pub async fn run(client: Client, settings: Settings, applier: impl Applier) -> Result<(), Error> {
    let changed = Arc::new(Notify::new());
    let deadline = tokio::time::Instant::now() + settings.start_limit;
    let not_listed = |missing: String| Error::NotListed {
        missing,
        limit: settings.start_limit,
    };
    // The watches; they end with this function.
    let mut tasks = tokio::task::JoinSet::new();
    let mut dynamic = BTreeMap::new();
    for (kind, version, _, required) in KINDS {
        let ar = resource(kind, version);
        let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
        let probe = ListParams::default().limit(1);
        match tokio::time::timeout_at(deadline, api.list(&probe))
            .await
            .map_err(|_| not_listed(kind.into()))?
        {
            Ok(_) => {}
            Err(kube::Error::Api(e)) if e.code == 404 => {
                if required {
                    return Err(Error::MissingCrd(format!("{GROUP}/{version} {kind}")));
                }
                tracing::info!(kind, version, "not served by this cluster; skipped");
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        let store = watch(
            api,
            watcher::Config::default(),
            ar.clone(),
            &changed,
            &mut tasks,
            kind,
        );
        dynamic.insert(kind, (ar, store));
    }
    let w = Watched {
        dynamic,
        services: watch(
            Api::all(client.clone()),
            watcher::Config::default(),
            (),
            &changed,
            &mut tasks,
            "Service",
        ),
        slices: watch(
            Api::all(client.clone()),
            watcher::Config::default(),
            (),
            &changed,
            &mut tasks,
            "EndpointSlice",
        ),
        secrets: watch(
            Api::all(client.clone()),
            watcher::Config::default().fields("type=kubernetes.io/tls"),
            (),
            &changed,
            &mut tasks,
            "Secret",
        ),
        namespaces: watch(
            Api::all(client.clone()),
            watcher::Config::default(),
            (),
            &changed,
            &mut tasks,
            "Namespace",
        ),
    };
    // Past the deadline a kind that was listed still counts as listed, so
    // the error names exactly those that were not.
    let mut missing = Vec::new();
    for (kind, (_, s)) in &w.dynamic {
        tracing::debug!(kind, "waiting for the first listing");
        if !listed(s, deadline).await {
            missing.push(*kind);
        }
    }
    for (kind, ok) in [
        ("Service", listed(&w.services, deadline).await),
        ("EndpointSlice", listed(&w.slices, deadline).await),
        ("Secret", listed(&w.secrets, deadline).await),
        ("Namespace", listed(&w.namespaces, deadline).await),
    ] {
        if !ok {
            missing.push(kind);
        }
    }
    if !missing.is_empty() {
        return Err(not_listed(missing.join(", ")));
    }
    tracing::info!(controller = %settings.options.controller_name, "cluster listed; serving Gateway API");

    let tls_dir = settings.state_dir.join("kubernetes-tls");
    let mut last: Option<gc::GatewayConfig> = None;
    let mut checked: BTreeMap<PathBuf, bool> = BTreeMap::new();
    loop {
        let (cluster, raw) = snapshot(&w);
        let mut cluster = cluster;
        match write_secrets(
            &tls_dir,
            &w.secrets,
            &cluster,
            &settings.options.controller_name,
        ) {
            Ok(files) => cluster.secrets = files,
            Err(e) => {
                tracing::error!(error = %e, "cannot write certificates; HTTPS listeners stay without them")
            }
        }
        // Files are named by content, so a result holds until they change.
        checked.retain(|p, _| cluster.secrets.values().any(|f| f.cert_path == *p));
        let mut bad = BTreeSet::new();
        for (key, files) in &cluster.secrets {
            let ok = *checked
                .entry(files.cert_path.clone())
                .or_insert_with(|| applier.certificate_ok(files));
            if !ok {
                tracing::warn!(namespace = %key.0, secret = %key.1, "TLS Secret does not hold a usable certificate and key; leaving it out");
                bad.insert(key.clone());
            }
        }
        if let Some(t) = apply(&settings.options, &cluster, &applier, &mut last, bad).await
            && settings.write_status
        {
            write_status(&client, &settings.options.controller_name, &raw, &t).await;
        }
        changed.notified().await;
        tokio::time::sleep(COALESCE).await;
    }
}

/// Translates and applies, leaving out certificates the gateway refuses.
/// Returns the translation that is live (None when nothing could be
/// applied).
async fn apply(
    options: &Options,
    cluster: &Cluster,
    applier: &impl Applier,
    last: &mut Option<gc::GatewayConfig>,
    mut bad: BTreeSet<Key>,
) -> Option<Translation> {
    let mut retries = 0;
    loop {
        let t = translate::translate_without(cluster, options, &bad);
        if last.as_ref() == Some(&t.config) {
            return Some(t);
        }
        match applier.apply(t.config.clone()).await {
            Ok(()) => {
                tracing::info!(
                    routes = t.config.routes.len(),
                    tcp_routes = t.config.tcp_routes.len(),
                    left_out = bad.len(),
                    "Gateway API configuration applied"
                );
                *last = Some(t.config.clone());
                return Some(t);
            }
            Err(ApplyFailure::Certificate(name)) => match t.cert_secrets.get(&name) {
                Some(secret) if retries < MAX_EXCLUSIONS && bad.insert(secret.clone()) => {
                    retries += 1;
                    tracing::warn!(namespace = %secret.0, secret = %secret.1, "certificate refused by the gateway; leaving it out");
                }
                _ => {
                    tracing::error!(certificate = %name, "certificate refused; configuration not applied");
                    return None;
                }
            },
            Err(ApplyFailure::Other(e)) => {
                tracing::error!(error = %e, "Gateway API configuration refused; the previous one stays live");
                return None;
            }
        }
    }
}

/// Raw objects needed for status: generation and current status.
#[derive(Default)]
struct Raw {
    objects: BTreeMap<(&'static str, String, String), Arc<DynamicObject>>,
}

fn meta_of(o: &DynamicObject) -> Meta {
    Meta {
        namespace: o.metadata.namespace.clone().unwrap_or_default(),
        name: o.metadata.name.clone().unwrap_or_default(),
        created: o
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| t.0.to_string())
            .unwrap_or_default(),
        generation: o.metadata.generation.unwrap_or(0),
    }
}

fn objects<S: serde::de::DeserializeOwned>(
    w: &Watched,
    kind: &'static str,
    raw: &mut Raw,
) -> Vec<Object<S>> {
    let Some((_, store)) = w.dynamic.get(kind) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for o in store.state() {
        let meta = meta_of(&o);
        let spec = o.data.get("spec").cloned().unwrap_or(Value::Null);
        match serde_json::from_value::<S>(spec) {
            Ok(spec) => {
                raw.objects
                    .insert((kind, meta.namespace.clone(), meta.name.clone()), o.clone());
                out.push(Object { meta, spec });
            }
            Err(e) => {
                tracing::warn!(kind, namespace = %meta.namespace, name = %meta.name, error = %e, "spec not understood; ignored")
            }
        }
    }
    out
}

fn snapshot(w: &Watched) -> (Cluster, Raw) {
    let mut raw = Raw::default();
    let mut c = Cluster {
        classes: objects(w, "GatewayClass", &mut raw),
        gateways: objects(w, "Gateway", &mut raw),
        http_routes: objects(w, "HTTPRoute", &mut raw),
        grpc_routes: objects(w, "GRPCRoute", &mut raw),
        tls_routes: objects(w, "TLSRoute", &mut raw),
        tcp_routes: objects(w, "TCPRoute", &mut raw),
        grants: objects(w, "ReferenceGrant", &mut raw),
        ..Default::default()
    };
    for s in w.services.state() {
        let Some(spec) = &s.spec else { continue };
        c.services.push(Service {
            namespace: s.metadata.namespace.clone().unwrap_or_default(),
            name: s.metadata.name.clone().unwrap_or_default(),
            external_name: spec.type_.as_deref() == Some("ExternalName"),
            ports: spec
                .ports
                .iter()
                .flatten()
                .filter_map(|p| {
                    Some(ServicePort {
                        name: p.name.clone().unwrap_or_default(),
                        port: u16::try_from(p.port).ok()?,
                        app_protocol: p.app_protocol.clone(),
                    })
                })
                .collect(),
        });
    }
    for e in w.slices.state() {
        let Some(service) = e
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("kubernetes.io/service-name"))
        else {
            continue;
        };
        c.endpoints.push(EndpointSlice {
            namespace: e.metadata.namespace.clone().unwrap_or_default(),
            service: service.clone(),
            ports: e
                .ports
                .iter()
                .flatten()
                .filter_map(|p| {
                    Some((
                        p.name.clone().unwrap_or_default(),
                        u16::try_from(p.port?).ok()?,
                    ))
                })
                .collect(),
            ready: e
                .endpoints
                .iter()
                // An unknown readiness counts as ready (the API's rule).
                .filter(|ep| ep.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true))
                .flat_map(|ep| ep.addresses.iter().filter_map(|a| a.parse::<IpAddr>().ok()))
                .collect(),
        });
    }
    for n in w.namespaces.state() {
        if let Some(name) = &n.metadata.name {
            c.namespaces
                .insert(name.clone(), n.metadata.labels.clone().unwrap_or_default());
        }
    }
    (c, raw)
}

/// Secrets named by listeners of Gateways of this controller's classes:
/// no other private key is written to disk.
fn referenced_secrets(c: &Cluster, controller: &str) -> BTreeSet<Key> {
    let ours: BTreeSet<&str> = c
        .classes
        .iter()
        .filter(|k| k.spec.controller_name == controller)
        .map(|k| k.meta.name.as_str())
        .collect();
    let mut out = BTreeSet::new();
    for g in c
        .gateways
        .iter()
        .filter(|g| ours.contains(g.spec.gateway_class_name.as_str()))
    {
        for l in &g.spec.listeners {
            for r in l.tls.iter().flat_map(|t| &t.certificate_refs) {
                let ns = r
                    .namespace
                    .clone()
                    .unwrap_or_else(|| g.meta.namespace.clone());
                // Another namespace's Secret only with its ReferenceGrant.
                if ns != g.meta.namespace
                    && !translate::granted(
                        c,
                        &g.meta.namespace,
                        "Gateway",
                        "",
                        "Secret",
                        &ns,
                        &r.name,
                    )
                {
                    continue;
                }
                out.insert((ns, r.name.clone()));
            }
        }
    }
    out
}

/// A Kubernetes object name safe as one path segment.
fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// FNV-1a over the certificate and key: names the files, so a changed
/// Secret gives a changed document (and is loaded again).
fn content_id(cert: &[u8], key: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in cert.iter().chain([0xff].iter()).chain(key) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Writes referenced TLS Secrets below `dir` and removes files of Secrets
/// no longer referenced. Returns the files by Secret.
fn write_secrets(
    dir: &Path,
    secrets: &Store<Secret>,
    c: &Cluster,
    controller: &str,
) -> Result<BTreeMap<Key, CertFiles>, Error> {
    let wanted = referenced_secrets(c, controller);
    let mut out = BTreeMap::new();
    let mut keep: BTreeSet<PathBuf> = BTreeSet::new();
    create_private_dir(dir)?;
    let mut state = secrets.state();
    state.sort_by(|a, b| {
        (&a.metadata.namespace, &a.metadata.name).cmp(&(&b.metadata.namespace, &b.metadata.name))
    });
    let mut total: usize = 0;
    for s in state {
        let key = (
            s.metadata.namespace.clone().unwrap_or_default(),
            s.metadata.name.clone().unwrap_or_default(),
        );
        if !wanted.contains(&key) || !safe_segment(&key.0) || !safe_segment(&key.1) {
            continue;
        }
        let Some(data) = &s.data else { continue };
        let (Some(cert), Some(pkey)) = (data.get("tls.crt"), data.get("tls.key")) else {
            continue;
        };
        if cert.0.is_empty() || pkey.0.is_empty() {
            continue;
        }
        let size = cert.0.len() + pkey.0.len();
        if size > MAX_SECRET_BYTES {
            tracing::warn!(namespace = %key.0, secret = %key.1, bytes = size, "TLS Secret too large; leaving it out");
            continue;
        }
        if total + size > MAX_TOTAL_SECRET_BYTES {
            tracing::warn!(namespace = %key.0, secret = %key.1, "certificate space used up; leaving this TLS Secret out");
            continue;
        }
        // Named by hashes: Secret names can be longer than a file name.
        let stem = format!(
            "{}-{}",
            content_id(key.1.as_bytes(), b""),
            content_id(&cert.0, &pkey.0)
        );
        let ns_dir = dir.join(&key.0);
        let cert_path = ns_dir.join(format!("{stem}.crt"));
        let key_path = ns_dir.join(format!("{stem}.key"));
        // One Secret that cannot be written never costs the others.
        let written = create_private_dir(&ns_dir)
            .and_then(|()| write_private(&cert_path, &cert.0))
            .and_then(|()| write_private(&key_path, &pkey.0));
        if let Err(e) = written {
            tracing::warn!(namespace = %key.0, secret = %key.1, error = %e, "cannot write TLS Secret; leaving it out");
            continue;
        }
        total += size;
        keep.insert(cert_path.clone());
        keep.insert(key_path.clone());
        out.insert(
            key,
            CertFiles {
                cert_path,
                key_path,
            },
        );
    }
    if let Err(e) = remove_others(dir, &keep) {
        tracing::warn!(error = %e, "cannot remove old certificate files");
    }
    Ok(out)
}

fn io(what: &str, p: &Path, e: std::io::Error) -> Error {
    Error::Io(format!("{what} {}: {e}", p.display()))
}

fn create_private_dir(p: &Path) -> Result<(), Error> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let m = std::fs::symlink_metadata(p).map_err(|e| io("cannot inspect", p, e))?;
            if !m.is_dir() {
                return Err(Error::Io(format!("{} is not a directory", p.display())));
            }
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| io("cannot restrict", p, e))
        }
        Err(e) => Err(io("cannot create", p, e)),
    }
}

/// Writes a file only the owner can read, through a temporary name, so the
/// gateway never loads a half-written key. Unchanged files are left alone.
fn write_private(p: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if std::fs::read(p).is_ok_and(|have| have == bytes) {
        return Ok(());
    }
    let tmp = p.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| io("cannot create", &tmp, e))?;
    f.write_all(bytes)
        .map_err(|e| io("cannot write", &tmp, e))?;
    f.sync_all().map_err(|e| io("cannot sync", &tmp, e))?;
    std::fs::rename(&tmp, p).map_err(|e| io("cannot rename", p, e))
}

/// Removes files below `dir` (one level of namespace directories) that
/// are not in `keep`, and namespace directories left empty.
fn remove_others(dir: &Path, keep: &BTreeSet<PathBuf>) -> Result<(), Error> {
    let entries = std::fs::read_dir(dir).map_err(|e| io("cannot list", dir, e))?;
    for ns in entries.flatten() {
        let path = ns.path();
        let Ok(kind) = ns.file_type() else { continue };
        if !kind.is_dir() {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let Ok(files) = std::fs::read_dir(&path) else {
            continue;
        };
        for f in files.flatten() {
            if !keep.contains(&f.path()) {
                let _ = std::fs::remove_file(f.path());
            }
        }
        let _ = std::fs::remove_dir(&path); // only succeeds when empty
    }
    Ok(())
}

// ---- status ----

fn now() -> String {
    let t = k8s_openapi::jiff::Timestamp::now();
    k8s_openapi::jiff::Timestamp::from_second(t.as_second())
        .map(|t| t.to_string())
        .unwrap_or_else(|_| t.to_string())
}

/// Conditions as the API wants them; transition times kept from `old`
/// where the status did not change.
fn conditions(list: &[Condition], generation: i64, old: Option<&Value>) -> Value {
    let old: Vec<Value> = old.and_then(Value::as_array).cloned().unwrap_or_default();
    let now = now();
    Value::Array(
        list.iter()
            .map(|c| {
                let status = if c.status { "True" } else { "False" };
                let since = old
                    .iter()
                    .find(|o| o["type"] == c.kind && o["status"] == status)
                    .and_then(|o| o["lastTransitionTime"].as_str())
                    .map_or_else(|| now.clone(), str::to_owned);
                json!({
                    "type": c.kind,
                    "status": status,
                    "reason": c.reason,
                    "message": c.message,
                    "lastTransitionTime": since,
                    "observedGeneration": generation,
                })
            })
            .collect(),
    )
}

/// Whether two condition lists say the same, ignoring transition times.
fn same_conditions(a: &Value, b: &Value) -> bool {
    let strip = |v: &Value| -> Vec<Value> {
        v.as_array()
            .map(|l| {
                l.iter()
                    .map(|c| {
                        let mut c = c.clone();
                        if let Some(o) = c.as_object_mut() {
                            o.remove("lastTransitionTime");
                        }
                        c
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    strip(a) == strip(b)
}

/// Merge-patches the status, conditioned on the version that was read:
/// a write by someone else in between makes it fail (409), and the next
/// round works from the new version instead of overwriting it.
async fn patch(client: &Client, kind: &'static str, o: &DynamicObject, status: Value) {
    let ns = o.metadata.namespace.as_deref().unwrap_or_default();
    let name = o.metadata.name.as_deref().unwrap_or_default();
    let Some(version_of_read) = o.metadata.resource_version.as_deref() else {
        return;
    };
    let Some((_, version, namespaced, _)) = KINDS.iter().find(|k| k.0 == kind) else {
        return;
    };
    let ar = resource(kind, version);
    let api: Api<DynamicObject> = if *namespaced {
        Api::namespaced_with(client.clone(), ns, &ar)
    } else {
        Api::all_with(client.clone(), &ar)
    };
    let body = json!({
        "metadata": { "resourceVersion": version_of_read },
        "status": status,
    });
    match api
        .patch_status(name, &PatchParams::default(), &Patch::Merge(&body))
        .await
    {
        Ok(_) => {}
        Err(kube::Error::Api(e)) if e.code == 409 => {
            tracing::debug!(
                kind,
                namespace = ns,
                name,
                "status changed meanwhile; written next round"
            );
        }
        Err(e) => tracing::warn!(kind, namespace = ns, name, error = %e, "cannot write status"),
    }
}

async fn write_status(client: &Client, controller: &str, raw: &Raw, t: &Translation) {
    for (class, cond) in &t.status.classes {
        let Some(o) = raw
            .objects
            .get(&("GatewayClass", String::new(), class.clone()))
        else {
            continue;
        };
        let generation = o.metadata.generation.unwrap_or(0);
        let old = o.data.pointer("/status/conditions");
        let new = conditions(std::slice::from_ref(cond), generation, old);
        if old.is_some_and(|old| same_conditions(old, &new)) {
            continue;
        }
        patch(client, "GatewayClass", o, json!({ "conditions": new })).await;
    }
    for ((ns, name), st) in &t.status.gateways {
        let Some(o) = raw.objects.get(&("Gateway", ns.clone(), name.clone())) else {
            continue;
        };
        let generation = o.metadata.generation.unwrap_or(0);
        let old_listeners = o
            .data
            .pointer("/status/listeners")
            .and_then(Value::as_array);
        let listeners: Vec<Value> = st
            .listeners
            .iter()
            .map(|l| {
                let old = old_listeners
                    .and_then(|v| v.iter().find(|x| x["name"] == l.name.as_str()))
                    .map(|x| &x["conditions"]);
                json!({
                    "name": l.name,
                    "supportedKinds": l.supported_kinds.iter().map(|k| json!({ "group": GROUP, "kind": k })).collect::<Vec<_>>(),
                    "attachedRoutes": l.attached_routes,
                    "conditions": conditions(&l.conditions, generation, old),
                })
            })
            .collect();
        let new = json!({
            "conditions": conditions(&st.conditions, generation, o.data.pointer("/status/conditions")),
            "listeners": listeners,
        });
        if gateway_status_same(o.data.get("status"), &new) {
            continue;
        }
        patch(client, "Gateway", o, new).await;
    }
    for ((kind, ns, name), o) in &raw.objects {
        let route_kind = match *kind {
            "HTTPRoute" => RouteKind::Http,
            "GRPCRoute" => RouteKind::Grpc,
            "TLSRoute" => RouteKind::Tls,
            "TCPRoute" => RouteKind::Tcp,
            _ => continue,
        };
        let ours = t
            .status
            .routes
            .get(&(route_kind, ns.clone(), name.clone()))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let generation = o.metadata.generation.unwrap_or(0);
        let old: Vec<Value> = o
            .data
            .pointer("/status/parents")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let had_ours = old.iter().any(|p| p["controllerName"] == controller);
        if ours.is_empty() && !had_ours {
            continue;
        }
        let mut parents: Vec<Value> = old
            .iter()
            .filter(|p| p["controllerName"] != controller)
            .cloned()
            .collect();
        for RouteParentStatus {
            parent,
            conditions: c,
        } in ours
        {
            let parent_ref = serde_json::to_value(parent).unwrap_or(Value::Null);
            let previous = old
                .iter()
                .find(|p| p["controllerName"] == controller && p["parentRef"] == parent_ref)
                .map(|p| &p["conditions"]);
            parents.push(json!({
                "parentRef": parent_ref,
                "controllerName": controller,
                "conditions": conditions(c, generation, previous),
            }));
        }
        if parents_same(&old, &parents) {
            continue;
        }
        patch(client, kind, o, json!({ "parents": parents })).await;
    }
}

fn gateway_status_same(old: Option<&Value>, new: &Value) -> bool {
    let Some(old) = old else { return false };
    if !same_conditions(&old["conditions"], &new["conditions"]) {
        return false;
    }
    let (Some(a), Some(b)) = (old["listeners"].as_array(), new["listeners"].as_array()) else {
        return false;
    };
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x["name"] == y["name"]
                && x["attachedRoutes"] == y["attachedRoutes"]
                && x["supportedKinds"] == y["supportedKinds"]
                && same_conditions(&x["conditions"], &y["conditions"])
        })
}

fn parents_same(old: &[Value], new: &[Value]) -> bool {
    old.len() == new.len()
        && old.iter().zip(new).all(|(x, y)| {
            x["parentRef"] == y["parentRef"]
                && x["controllerName"] == y["controllerName"]
                && same_conditions(&x["conditions"], &y["conditions"])
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An API server on loopback: empty lists, watches that stay open, 403
    /// for paths that contain `denied`; with `silent` it accepts and never
    /// answers.
    #[allow(deprecated)] // the ring provider, as in the gateway's tls.rs
    fn api_server(denied: &'static str, silent: bool) -> Client {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut b = [0u8; 4096];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    if silent || path.contains("watch=") {
                        // Held open until the client goes.
                        let _ = s.read(&mut b);
                        return;
                    }
                    let (status, body) = if !denied.is_empty() && path.contains(denied) {
                        (
                            "403 Forbidden",
                            json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "message": "forbidden", "reason": "Forbidden", "code": 403}),
                        )
                    } else {
                        (
                            "200 OK",
                            json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": []}),
                        )
                    };
                    let body = body.to_string();
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        // Workspace builds hold more than one provider: name it, as the
        // gateway does. Another test may have been first.
        let _ = rustls::crypto::ring::default_provider().install_default();
        Client::try_from(kube::Config::new(url.parse().expect("url"))).expect("client")
    }

    #[derive(Clone, Default)]
    struct Applied(Arc<std::sync::atomic::AtomicUsize>);

    impl Applier for Applied {
        async fn apply(&self, _: gc::GatewayConfig) -> Result<(), ApplyFailure> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn certificate_ok(&self, _: &CertFiles) -> bool {
            true
        }
    }

    fn settings(start_limit: Duration) -> Settings {
        Settings {
            options: Options {
                controller_name: "example.test/gateway".into(),
                bind: std::net::IpAddr::from([127, 0, 0, 1]),
                template: gc::GatewayConfig::from_json(br#"{"version":1}"#).expect("template"),
                reserved_ports: Default::default(),
                own_ips: Default::default(),
            },
            state_dir: std::env::temp_dir().join(format!("pgw-k8s-start-{}", std::process::id())),
            write_status: false,
            start_limit,
        }
    }

    /// Why the start was given up. The limit leaves a loaded machine time
    /// for the listings that do answer.
    async fn start_error(client: Client) -> String {
        let limit = Duration::from_secs(5);
        let applied = Applied::default();
        let ended = tokio::time::timeout(
            Duration::from_secs(20),
            run(client, settings(limit), applied.clone()),
        )
        .await
        .expect("gives up at its limit");
        assert_eq!(applied.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        ended.expect_err("nothing was listed").to_string()
    }

    #[tokio::test]
    async fn an_api_server_that_never_answers_ends_the_start() {
        let e = start_error(api_server("", true)).await;
        assert!(e.contains("still missing: GatewayClass ("), "{e}");
    }

    #[tokio::test]
    async fn a_listing_that_is_refused_is_named() {
        let e = start_error(api_server("/secrets", false)).await;
        assert!(e.contains("still missing: Secret ("), "{e}");
    }

    #[tokio::test]
    async fn a_cluster_that_answers_is_served_past_the_start_limit() {
        let applied = Applied::default();
        let s = settings(Duration::from_secs(5));
        let dir = s.state_dir.clone();
        let ran = tokio::time::timeout(
            Duration::from_secs(7),
            run(api_server("", false), s, applied.clone()),
        )
        .await;
        let _ = std::fs::remove_dir_all(dir);
        assert!(ran.is_err(), "still running: {ran:?}");
        assert_eq!(applied.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn transition_times_are_kept_while_the_status_holds() {
        let c = |status| Condition {
            kind: "Accepted",
            status,
            reason: "Accepted",
            message: String::new(),
        };
        let old = json!([{ "type": "Accepted", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z" }]);
        let kept = conditions(&[c(true)], 3, Some(&old));
        assert_eq!(kept[0]["lastTransitionTime"], "2026-01-01T00:00:00Z");
        assert_eq!(kept[0]["observedGeneration"], 3);
        let moved = conditions(&[c(false)], 3, Some(&old));
        assert_ne!(moved[0]["lastTransitionTime"], "2026-01-01T00:00:00Z");
        assert!(same_conditions(&kept, &conditions(&[c(true)], 3, None)));
        assert!(!same_conditions(&kept, &moved));
    }

    #[test]
    fn only_secrets_of_our_gateways_are_written() {
        let class = |name: &str, controller: &str| Object {
            meta: Meta {
                name: name.into(),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: controller.into(),
            },
        };
        let gateway = |ns: &str, class: &str, secret: &str| Object {
            meta: Meta {
                namespace: ns.into(),
                name: "gw".into(),
                ..Default::default()
            },
            spec: serde_json::from_value::<GatewaySpec>(json!({
                "gatewayClassName": class,
                "listeners": [{ "name": "https", "port": 443, "protocol": "HTTPS",
                                "tls": { "certificateRefs": [{ "name": secret }] } }]
            }))
            .unwrap(),
        };
        let c = Cluster {
            classes: vec![class("ours", "me"), class("theirs", "someone-else")],
            gateways: vec![
                gateway("a", "ours", "mine"),
                gateway("b", "theirs", "not-mine"),
                gateway("c", "ours", "elsewhere"),
            ],
            ..Default::default()
        };
        // Gateway c/gw names Secret a/elsewhere: written only once a
        // ReferenceGrant in "a" allows it.
        let mut c = c;
        c.gateways[2].spec.listeners[0]
            .tls
            .as_mut()
            .unwrap()
            .certificate_refs[0]
            .namespace = Some("a".into());
        assert_eq!(
            referenced_secrets(&c, "me"),
            BTreeSet::from([("a".to_owned(), "mine".to_owned())])
        );
        c.grants.push(Object {
            meta: Meta {
                namespace: "a".into(),
                name: "g".into(),
                ..Default::default()
            },
            spec: serde_json::from_value(json!({
                "from": [{ "group": GROUP, "kind": "Gateway", "namespace": "c" }],
                "to": [{ "group": "", "kind": "Secret" }]
            }))
            .unwrap(),
        });
        assert_eq!(
            referenced_secrets(&c, "me"),
            BTreeSet::from([
                ("a".to_owned(), "elsewhere".to_owned()),
                ("a".to_owned(), "mine".to_owned())
            ])
        );
    }

    #[test]
    fn only_plain_object_names_become_path_segments() {
        assert!(safe_segment("team-a"));
        assert!(safe_segment("wild.example.com"));
        for bad in ["", ".", "..", "a/b", "A", "x\0", &"a".repeat(254)] {
            assert!(!safe_segment(bad), "{bad:?}");
        }
    }

    #[test]
    fn secret_files_are_private_named_by_content_and_cleaned_up() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "pgk-{}-{}",
            std::process::id(),
            content_id(b"t", b"u")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir(&dir).unwrap();
        let a = dir.join("ns");
        create_private_dir(&a).unwrap();
        let f = a.join("s.1.key");
        write_private(&f, b"key").unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        write_private(&f, b"key2").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"key2");
        std::fs::write(a.join("stale.crt"), b"x").unwrap();
        remove_others(&dir, &BTreeSet::from([f.clone()])).unwrap();
        assert!(f.exists());
        assert!(!a.join("stale.crt").exists());
        remove_others(&dir, &BTreeSet::new()).unwrap();
        assert!(!a.exists(), "empty namespace directories go");
        assert_ne!(content_id(b"a", b"bc"), content_id(b"ab", b"c"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_secret_never_costs_the_others() {
        use k8s_openapi::ByteString;
        let dir = std::env::temp_dir().join(format!(
            "pgk-w-{}-{}",
            std::process::id(),
            content_id(b"w", b"")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let long = "s".repeat(253);
        let gateway = |ns: &str, secrets: &[&str]| Object {
            meta: Meta {
                namespace: ns.into(),
                name: "gw".into(),
                ..Default::default()
            },
            spec: serde_json::from_value::<GatewaySpec>(json!({
                "gatewayClassName": "ours",
                "listeners": secrets.iter().enumerate().map(|(i, s)| json!({
                    "name": format!("l{i}"), "port": 443, "protocol": "HTTPS",
                    "hostname": format!("h{i}.{ns}.test"),
                    "tls": { "certificateRefs": [{ "name": s }] }
                })).collect::<Vec<_>>()
            }))
            .unwrap(),
        };
        let c = Cluster {
            classes: vec![Object {
                meta: Meta {
                    name: "ours".into(),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "me".into(),
                },
            }],
            gateways: vec![
                gateway("a", &[long.as_str(), "big", "fine"]),
                gateway("b", &["blocked"]),
            ],
            ..Default::default()
        };
        let secret = |ns: &str, name: &str, size: usize| {
            let mut s = Secret::default();
            s.metadata.namespace = Some(ns.into());
            s.metadata.name = Some(name.into());
            s.data = Some(
                [
                    ("tls.crt".to_owned(), ByteString(vec![b'c'; size])),
                    ("tls.key".to_owned(), ByteString(b"key".to_vec())),
                ]
                .into(),
            );
            s
        };
        let (store, mut writer) = reflector::store::<Secret>();
        for s in [
            secret("a", &long, 10),
            secret("a", "big", MAX_SECRET_BYTES + 1),
            secret("a", "fine", 10),
            secret("b", "blocked", 10),
        ] {
            writer.apply_watcher_event(&watcher::Event::Apply(s));
        }
        // Namespace b's directory cannot be created: a file is in the way.
        create_private_dir(&dir).unwrap();
        std::fs::write(dir.join("b"), b"in the way").unwrap();
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        let names: BTreeSet<&str> = files.keys().map(|k| k.1.as_str()).collect();
        assert_eq!(names, BTreeSet::from([long.as_str(), "fine"]));
        for f in files.values() {
            assert!(f.cert_path.exists() && f.key_path.exists());
            let n = f.cert_path.file_name().unwrap().len();
            assert!(n < 64, "file names do not grow with Secret names: {n}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
