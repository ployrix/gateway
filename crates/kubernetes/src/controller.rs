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
use crate::translate::{
    self, Condition, Key, LeftOut, Options, RouteKind, RouteParentStatus, Translation, digest,
};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service as K8sService};
use k8s_openapi::api::discovery::v1::EndpointSlice as K8sSlice;
use kube::api::{
    ApiResource, DynamicObject, GroupVersionKind, ListParams, PartialObjectMeta, Patch, PatchParams,
};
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

/// A ConfigMap that could not be read is asked for again after this.
const READ_AGAIN: Duration = Duration::from_secs(15);
/// When a port the gateway could not listen on is tried again.
const PORT_AGAIN: Duration = Duration::from_secs(60);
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
/// Those of one namespace, so that none takes the others' certificates away.
const NAMESPACE_SECRET_BYTES: usize = MAX_TOTAL_SECRET_BYTES / 4;

/// Why the gateway refused a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyFailure {
    /// The named certificate could not be loaded.
    Certificate(String),
    /// The gateway cannot listen on this port, and why.
    Port(u16, String),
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
    /// Those of `hosts` the certificate is not valid for.
    fn not_valid_for(&self, files: &CertFiles, hosts: &[String]) -> Vec<String>;
    /// Whether the gateway would take `pem` as the authorities of an
    /// application's certificate (`upstreams[].tls.ca`).
    fn authority_ok(&self, pem: &str) -> bool;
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
    /// How often what the cluster did not serve, or the service account
    /// could not read, is looked for again ([`LOOK_AGAIN`]).
    pub look_again: Duration,
}

/// Time for the cluster's first full listing. Generous for a large
/// cluster; an API server that never answers, or a listing the service
/// account may not make, does not get better by waiting longer.
pub const START_LIMIT: Duration = Duration::from_secs(120);

/// A policy kind installed later, or a permission given later, counts from
/// then on without a restart.
pub const LOOK_AGAIN: Duration = Duration::from_secs(300);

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

/// TLS to backends; the newest version the cluster serves is watched.
const BACKEND_TLS: &str = "BackendTLSPolicy";

/// Gateway API kinds: (kind, version, namespaced, required).
const KINDS: [(&str, &str, bool, bool); 9] = [
    ("GatewayClass", "v1", false, true),
    ("Gateway", "v1", true, true),
    ("HTTPRoute", "v1", true, true),
    ("GRPCRoute", "v1", true, false),
    ("ReferenceGrant", "v1beta1", true, false),
    ("TLSRoute", "v1alpha2", true, false),
    ("TCPRoute", "v1alpha2", true, false),
    (BACKEND_TLS, "v1", true, false),
    (BACKEND_TLS, "v1alpha3", true, false),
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
    /// Which ConfigMaps there are and their versions, never what is in
    /// them; None when no BackendTLSPolicy can name one.
    config_maps: Option<Store<PartialObjectMeta<ConfigMap>>>,
    backend_tls_unread: bool,
}

/// What could not be watched at the start.
#[derive(Default)]
struct Missing {
    kinds: Vec<ApiResource>,
    config_maps: bool,
}

impl Missing {
    fn none(&self) -> bool {
        self.kinds.is_empty() && !self.config_maps
    }

    /// Returns once one of them can be listed.
    async fn appears(self, client: Client, look_again: Duration) {
        let probe = ListParams::default().limit(1);
        loop {
            tokio::time::sleep(look_again).await;
            for ar in &self.kinds {
                let api: Api<DynamicObject> = Api::all_with(client.clone(), ar);
                if let Ok(Ok(_)) = tokio::time::timeout(READ_AGAIN, api.list(&probe)).await {
                    tracing::info!(kind = %ar.kind, version = %ar.version, "served by the cluster now; reading it anew");
                    return;
                }
            }
            if self.config_maps {
                let api: Api<PartialObjectMeta<ConfigMap>> = Api::all(client.clone());
                if let Ok(Ok(_)) = tokio::time::timeout(READ_AGAIN, api.list(&probe)).await {
                    tracing::info!("ConfigMaps may be read now; reading the cluster anew");
                    return;
                }
            }
        }
    }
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
    loop {
        follow(&client, &settings, &applier).await?;
    }
}

/// Keeps the gateway as the cluster says. Returns when something it could
/// not watch can be.
async fn follow(client: &Client, settings: &Settings, applier: &impl Applier) -> Result<(), Error> {
    let changed = Arc::new(Notify::new());
    let deadline = tokio::time::Instant::now() + settings.start_limit;
    let not_listed = |missing: String| Error::NotListed {
        missing,
        limit: settings.start_limit,
    };
    let probe = || ListParams::default().limit(1);
    // The watches; they end with this function.
    let mut tasks = tokio::task::JoinSet::new();
    let mut dynamic = BTreeMap::new();
    let mut absent = Missing::default();
    let mut backend_tls_unread = false;
    for (kind, version, _, required) in KINDS {
        if dynamic.contains_key(kind) {
            continue;
        }
        let ar = resource(kind, version);
        let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
        match tokio::time::timeout_at(deadline, api.list(&probe()))
            .await
            .map_err(|_| not_listed(kind.into()))?
        {
            Ok(_) => {}
            Err(kube::Error::Api(e)) if e.code == 404 => {
                if required {
                    return Err(Error::MissingCrd(format!("{GROUP}/{version} {kind}")));
                }
                tracing::info!(kind, version, "not served by this cluster; skipped");
                absent.kinds.push(ar);
                continue;
            }
            // A manifest from before this kind was read: what worked with
            // it goes on, and says what it does not see.
            Err(kube::Error::Api(e)) if e.code == 403 && kind == BACKEND_TLS => {
                tracing::warn!(version, error = %e, "BackendTLSPolicy objects may not be read and have no effect; apply the current manifest's ClusterRole");
                absent.kinds.push(ar);
                backend_tls_unread = true;
                break;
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
    let config_maps = if dynamic.contains_key(BACKEND_TLS) {
        let api: Api<PartialObjectMeta<ConfigMap>> = Api::all(client.clone());
        match tokio::time::timeout_at(deadline, api.list(&probe()))
            .await
            .map_err(|_| not_listed("ConfigMap".into()))?
        {
            Ok(_) => Some(watch(
                api,
                watcher::Config::default(),
                (),
                &changed,
                &mut tasks,
                "ConfigMap",
            )),
            Err(kube::Error::Api(e)) if e.code == 403 => {
                tracing::warn!(error = %e, "ConfigMaps may not be read: Services whose BackendTLSPolicy names one are not reached; apply the current manifest's ClusterRole");
                absent.config_maps = true;
                None
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let w = Watched {
        dynamic,
        config_maps,
        backend_tls_unread,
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
        (
            "ConfigMap",
            match &w.config_maps {
                Some(s) => listed(s, deadline).await,
                None => true,
            },
        ),
    ] {
        if !ok {
            missing.push(kind);
        }
    }
    if !missing.is_empty() {
        return Err(not_listed(missing.join(", ")));
    }
    tracing::info!(controller = %settings.options.controller_name, "cluster listed; serving Gateway API");

    let appeared = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if !absent.none() {
        let (client, changed, appeared) = (client.clone(), changed.clone(), appeared.clone());
        let look_again = settings.look_again;
        tasks.spawn(async move {
            absent.appears(client, look_again).await;
            appeared.store(true, std::sync::atomic::Ordering::Release);
            changed.notify_one();
        });
    }

    let tls_dir = settings.state_dir.join("kubernetes-tls");
    let mut last: Option<gc::GatewayConfig> = None;
    let mut checked = CheckedCertificates::default();
    let mut authorities = Authorities::default();
    loop {
        let (mut cluster, raw) = snapshot(&w);
        cluster.serving = serving(&raw, &settings.options.controller_name);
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
        if let Some(maps) = &w.config_maps {
            if !authorities.read(client, maps, &cluster, applier).await {
                let changed = changed.clone();
                tasks.spawn(async move {
                    tokio::time::sleep(READ_AGAIN).await;
                    changed.notify_one();
                });
            }
            cluster.authorities = authorities.usable();
        }
        // Tasks that ended; the watches never do.
        while tasks.try_join_next().is_some() {}
        let mut left_out = checked.left_out(&cluster, applier);
        if let Some(t) = apply(
            &settings.options,
            &cluster,
            applier,
            &mut last,
            &mut left_out,
        )
        .await
            && settings.write_status
        {
            write_status(client, &settings.options.controller_name, &raw, &t).await;
        }
        tokio::select! {
            () = changed.notified() => {}
            // The port may be free by then; nothing else would tell.
            () = tokio::time::sleep(PORT_AGAIN), if !left_out.ports.is_empty() => {}
        }
        if appeared.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        tokio::time::sleep(COALESCE).await;
    }
}

/// What is known of the certificates in use, by file. Files are named by
/// content, so it holds until they change.
#[derive(Default)]
struct CheckedCertificates(BTreeMap<PathBuf, (bool, BTreeMap<String, bool>)>);

impl CheckedCertificates {
    /// The Secrets of `c` the gateway cannot use, and the host names of
    /// listeners the certificates of the others are not valid for: found
    /// before applying, so that a listener with the wrong one costs nobody
    /// else that Secret, or the configuration.
    fn left_out(&mut self, c: &Cluster, applier: &impl Applier) -> LeftOut {
        self.0
            .retain(|p, _| c.secrets.values().any(|f| f.cert_path == *p));
        let mut hosts: BTreeMap<Key, BTreeSet<&str>> = BTreeMap::new();
        for g in &c.gateways {
            for l in &g.spec.listeners {
                let first = l.tls.as_ref().and_then(|t| t.certificate_refs.first());
                if let (Some(host), Some(r)) = (&l.hostname, first) {
                    let ns = r.namespace.as_ref().unwrap_or(&g.meta.namespace);
                    let key = (ns.clone(), r.name.clone());
                    hosts.entry(key).or_default().insert(host);
                }
            }
        }
        let mut out = LeftOut::default();
        for (key, files) in &c.secrets {
            let (ok, valid) = self
                .0
                .entry(files.cert_path.clone())
                .or_insert_with(|| (applier.certificate_ok(files), BTreeMap::new()));
            if !*ok {
                tracing::warn!(namespace = %key.0, secret = %key.1, "TLS Secret does not hold a usable certificate and key; leaving it out");
                out.secrets.insert(key.clone());
                continue;
            }
            let hosts = hosts.remove(key).unwrap_or_default();
            valid.retain(|h, _| hosts.contains(h.as_str()));
            let new: Vec<String> = hosts
                .iter()
                .filter(|h| !valid.contains_key(**h))
                .map(|h| (*h).to_owned())
                .collect();
            if !new.is_empty() {
                let wrong = applier.not_valid_for(files, &new);
                valid.extend(new.into_iter().map(|h| {
                    let ok = !wrong.contains(&h);
                    (h, ok)
                }));
            }
            for (host, _) in valid.iter().filter(|(_, ok)| !**ok) {
                tracing::warn!(namespace = %key.0, secret = %key.1, %host, "the certificate is not valid for the listener's host name; leaving the listener out");
                out.hosts.insert((key.clone(), host.clone()));
            }
        }
        out
    }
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

/// Translates, without the names a certificate was given that it is not
/// valid for: the gateway would refuse the whole configuration for one.
fn checked_translation(
    options: &Options,
    cluster: &Cluster,
    applier: &impl Applier,
    left_out: &mut LeftOut,
) -> Translation {
    loop {
        let t = beside_the_rest(|| translate::translate_without(cluster, options, left_out));
        let mut told: BTreeMap<&Key, Vec<String>> = BTreeMap::new();
        for (key, host) in &t.told {
            told.entry(key).or_default().push(host.clone());
        }
        let mut again = false;
        for (key, hosts) in told {
            let files = cluster.secrets.get(key);
            for h in files.map_or_else(Vec::new, |f| applier.not_valid_for(f, &hosts)) {
                again |= left_out.hosts.insert((key.clone(), h));
            }
        }
        if !again {
            return t;
        }
    }
}

/// Translates and applies, leaving out certificates the gateway refuses
/// and ports it cannot listen on, which are added to `left_out`. Returns
/// the translation that is live (None when nothing could be applied).
async fn apply(
    options: &Options,
    cluster: &Cluster,
    applier: &impl Applier,
    last: &mut Option<gc::GatewayConfig>,
    left_out: &mut LeftOut,
) -> Option<Translation> {
    let mut retries = 0;
    loop {
        let t = checked_translation(options, cluster, applier, left_out);
        if last.as_ref() == Some(&t.config) {
            return Some(t);
        }
        match applier.apply(t.config.clone()).await {
            Ok(()) => {
                tracing::info!(
                    routes = t.config.routes.len(),
                    tcp_routes = t.config.tcp_routes.len(),
                    left_out = left_out.secrets.len() + left_out.hosts.len() + left_out.ports.len(),
                    "Gateway API configuration applied"
                );
                *last = Some(t.config.clone());
                return Some(t);
            }
            Err(ApplyFailure::Certificate(name)) => match t.cert_secrets.get(&name) {
                Some(secret)
                    if retries < MAX_EXCLUSIONS && left_out.secrets.insert(secret.clone()) =>
                {
                    retries += 1;
                    tracing::warn!(namespace = %secret.0, secret = %secret.1, "certificate refused by the gateway; leaving it out");
                }
                _ => {
                    tracing::error!(certificate = %name, "certificate refused; configuration not applied");
                    return None;
                }
            },
            // At most `MAX_PORTS` of them, each once.
            Err(ApplyFailure::Port(port, e)) if left_out.ports.insert(port) => {
                tracing::warn!(port, error = %e, "cannot listen on a port; leaving its listeners out");
            }
            Err(ApplyFailure::Other(e) | ApplyFailure::Port(_, e)) => {
                tracing::error!(error = %e, "Gateway API configuration refused; the previous one stays live");
                return None;
            }
        }
    }
}

/// `ca.crt` of the ConfigMaps that policies name, as last read.
#[derive(Default)]
struct Authorities {
    /// By (namespace, name): the version read, and its text when the
    /// gateway can use it.
    read: BTreeMap<Key, (String, Option<String>)>,
}

impl Authorities {
    /// Reads what changed. False when something could not be read: it is
    /// kept as it was and has to be asked for again.
    async fn read(
        &mut self,
        client: &Client,
        maps: &Store<PartialObjectMeta<ConfigMap>>,
        c: &Cluster,
        applier: &impl Applier,
    ) -> bool {
        let named: BTreeSet<Key> = c
            .backend_tls
            .iter()
            .flat_map(|p| {
                p.spec
                    .validation
                    .ca_certificate_refs
                    .iter()
                    .filter(|r| r.kind.as_deref() == Some("ConfigMap"))
                    .map(|r| (p.meta.namespace.clone(), r.name.clone()))
            })
            .collect();
        self.read.retain(|k, _| named.contains(k));
        let mut all = true;
        for key in named {
            let at =
                reflector::ObjectRef::<PartialObjectMeta<ConfigMap>>::new(&key.1).within(&key.0);
            let Some(version) = maps
                .get(&at)
                .map(|m| m.metadata.resource_version.clone().unwrap_or_default())
            else {
                self.read.remove(&key);
                continue;
            };
            if self.read.get(&key).is_some_and(|(v, _)| *v == version) {
                continue;
            }
            let api: Api<ConfigMap> = Api::namespaced(client.clone(), &key.0);
            match tokio::time::timeout(READ_AGAIN, api.get(&key.1)).await {
                Ok(Ok(m)) => {
                    let pem = m.data.unwrap_or_default().remove("ca.crt").filter(|p| {
                        p.len() <= gc::MAX_UPSTREAM_CA_BYTES && applier.authority_ok(p)
                    });
                    if pem.is_none() {
                        tracing::warn!(namespace = %key.0, config_map = %key.1, "ca.crt holds no usable certificates of authorities");
                    }
                    self.read.insert(key, (version, pem));
                }
                // Gone since it was listed: the watch says so next.
                Ok(Err(kube::Error::Api(e))) if e.code == 404 => {
                    self.read.remove(&key);
                }
                Ok(Err(e)) => {
                    tracing::warn!(namespace = %key.0, config_map = %key.1, error = %e, "cannot read the ConfigMap; trying again");
                    all = false;
                }
                Err(_) => {
                    tracing::warn!(namespace = %key.0, config_map = %key.1, "the API server does not answer; trying again");
                    all = false;
                }
            }
        }
        all
    }

    fn usable(&self) -> BTreeMap<Key, String> {
        self.read
            .iter()
            .filter_map(|(k, (_, pem))| Some((k.clone(), pem.clone()?)))
            .collect()
    }
}

/// Raw objects needed for status: generation and current status.
#[derive(Default)]
struct Raw {
    /// The version each kind is watched, and so written, in.
    resources: BTreeMap<&'static str, ApiResource>,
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
    let Some((resource, store)) = w.dynamic.get(kind) else {
        return Vec::new();
    };
    raw.resources.insert(kind, resource.clone());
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
        backend_tls: objects(w, BACKEND_TLS, &mut raw),
        backend_tls_unread: w.backend_tls_unread,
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

/// What the statuses this controller wrote say is served.
fn serving(raw: &Raw, controller: &str) -> Serving {
    let mut out = Serving::default();
    let list = |o: &DynamicObject, at: &str| -> Vec<Value> {
        let list = o.data.pointer(at).and_then(Value::as_array);
        list.cloned().unwrap_or_default()
    };
    let said = |of: &Value| -> Option<String> {
        let mut all = of["conditions"].as_array()?.iter();
        let c = all.find(|c| c["type"] == translate::SERVES)?;
        c["message"].as_str().map(str::to_owned)
    };
    // Another installation may have served the Gateway before.
    let ours = format!(" ({controller})");
    for ((kind, ns, name), o) in &raw.objects {
        if *kind == "Gateway" {
            for l in list(o, "/status/listeners") {
                let what = said(&l).and_then(|m| m.strip_suffix(&ours).map(str::to_owned));
                if let (Some(n), Some(m)) = (l["name"].as_str(), what) {
                    let gateway = (ns.clone(), name.clone());
                    out.listeners.insert((gateway, n.to_owned()), m);
                }
            }
            continue;
        }
        let parents = list(o, "/status/parents").into_iter();
        let hosts: Vec<String> = parents
            .filter(|p| p["controllerName"] == controller)
            .filter_map(|p| said(&p))
            .flat_map(|m| translate::listed_hosts(&m).collect::<Vec<_>>())
            .collect();
        if !hosts.is_empty() {
            out.routes.insert((kind, ns.clone(), name.clone()), hosts);
        }
    }
    out
}

/// Secrets named by listeners of Gateways of this controller's classes,
/// and whether one of these is served already: no other private key is
/// written to disk.
fn referenced_secrets(c: &Cluster, controller: &str) -> BTreeMap<Key, bool> {
    let ours: BTreeSet<&str> = c
        .classes
        .iter()
        .filter(|k| k.spec.controller_name == controller)
        .map(|k| k.meta.name.as_str())
        .collect();
    let mut out = BTreeMap::new();
    for g in c
        .gateways
        .iter()
        .filter(|g| ours.contains(g.spec.gateway_class_name.as_str()))
    {
        let gateway = (g.meta.namespace.clone(), g.meta.name.clone());
        for l in &g.spec.listeners {
            let served = translate::holds_secret(c, &gateway, l).is_some();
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
                *out.entry((ns, r.name.clone())).or_insert(false) |= served;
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

/// A digest of the certificate and key: names the files, so a changed
/// Secret gives a changed document (and is loaded again).
fn content_id(cert: &[u8], key: &[u8]) -> String {
    let parts = [digest(cert, 32), digest(key, 32)];
    digest(parts.concat().as_bytes(), 20)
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
    // Those in use before new ones: the small ones first, so none that
    // grows takes the place of others. New ones by age.
    let used = written_secrets(dir);
    let mut state = secrets.state();
    state.sort_by_cached_key(|s| {
        let m = &s.metadata;
        let (ns, name) = (
            m.namespace.clone().unwrap_or_default(),
            m.name.clone().unwrap_or_default(),
        );
        let file = (ns, content_id(name.as_bytes(), b""));
        let new = !used.contains(&file);
        let key = (file.0, name);
        let new = new && wanted.get(&key) != Some(&true);
        let data = s.data.iter().flatten().filter(|_| !new);
        let size: usize = data.map(|(_, v)| v.0.len()).sum();
        let since = m.creation_timestamp.as_ref().map(|t| t.0);
        (new, size, since, key)
    });
    let mut total: usize = 0;
    let mut by_namespace: BTreeMap<String, usize> = BTreeMap::new();
    for s in state {
        let key = (
            s.metadata.namespace.clone().unwrap_or_default(),
            s.metadata.name.clone().unwrap_or_default(),
        );
        if !wanted.contains_key(&key) || !safe_segment(&key.0) || !safe_segment(&key.1) {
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
        let theirs = by_namespace.entry(key.0.clone()).or_default();
        if total + size > MAX_TOTAL_SECRET_BYTES || *theirs + size > NAMESPACE_SECRET_BYTES {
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
        *theirs += size;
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

/// The Secrets with files below `dir`: their namespace and what the file
/// names have for theirs.
fn written_secrets(dir: &Path) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for ns in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(ns.path()).into_iter().flatten().flatten() {
            let (ns, file) = (ns.file_name(), f.file_name());
            if let (Some(ns), Some((name, _))) =
                (ns.to_str(), file.to_str().and_then(|f| f.split_once('-')))
            {
                out.insert((ns.to_owned(), name.to_owned()));
            }
        }
    }
    out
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
async fn patch(client: &Client, raw: &Raw, kind: &'static str, o: &DynamicObject, status: Value) {
    let ns = o.metadata.namespace.as_deref().unwrap_or_default();
    let name = o.metadata.name.as_deref().unwrap_or_default();
    let Some(version_of_read) = o.metadata.resource_version.as_deref() else {
        return;
    };
    let Some(ar) = raw.resources.get(kind) else {
        return;
    };
    let api: Api<DynamicObject> = if ns.is_empty() {
        Api::all_with(client.clone(), ar)
    } else {
        Api::namespaced_with(client.clone(), ns, ar)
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
        patch(client, raw, "GatewayClass", o, json!({ "conditions": new })).await;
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
        patch(client, raw, "Gateway", o, new).await;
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
        if same_entries(&old, &parents, "parentRef") {
            continue;
        }
        patch(client, raw, kind, o, json!({ "parents": parents })).await;
    }
    for ((kind, ns, name), o) in &raw.objects {
        if *kind != BACKEND_TLS {
            continue;
        }
        let ours = t.status.policies.get(&(ns.clone(), name.clone()));
        let old: Vec<Value> = o
            .data
            .pointer("/status/ancestors")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let new = ancestors(&old, controller, ours, o.metadata.generation.unwrap_or(0));
        if same_entries(&old, &new, "ancestorRef") {
            continue;
        }
        patch(client, raw, kind, o, json!({ "ancestors": new })).await;
    }
}

/// The status list of a policy: what other controllers wrote stays, and
/// ours has one entry for each Gateway, as far as the API takes them.
fn ancestors(
    old: &[Value],
    controller: &str,
    ours: Option<&crate::PolicyStatus>,
    generation: i64,
) -> Vec<Value> {
    let mut out: Vec<Value> = old
        .iter()
        .filter(|a| a["controllerName"] != controller)
        .cloned()
        .collect();
    let Some(ours) = ours else { return out };
    let room = crate::backend::MAX_ANCESTORS.saturating_sub(out.len());
    for (ns, name) in ours.gateways.iter().take(room) {
        let at = json!({ "group": GROUP, "kind": "Gateway", "namespace": ns, "name": name });
        let previous = old
            .iter()
            .find(|a| a["controllerName"] == controller && a["ancestorRef"] == at)
            .map(|a| &a["conditions"]);
        out.push(json!({
            "ancestorRef": at,
            "controllerName": controller,
            "conditions": conditions(&ours.conditions, generation, previous),
        }));
    }
    out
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

/// Whether two lists of a route's parents or a policy's ancestors, told
/// apart by `at`, say the same.
fn same_entries(old: &[Value], new: &[Value], at: &str) -> bool {
    old.len() == new.len()
        && old.iter().zip(new).all(|(x, y)| {
            x[at] == y[at]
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
    fn api_server(denied: &'static str, silent: bool) -> Client {
        api_server_until(denied, Arc::default(), silent)
    }

    /// `denied` is until `allowed`.
    #[allow(deprecated)] // the ring provider, as in the gateway's tls.rs
    fn api_server_until(
        denied: &'static str,
        allowed: Arc<std::sync::atomic::AtomicBool>,
        silent: bool,
    ) -> Client {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let allowed = allowed.load(std::sync::atomic::Ordering::SeqCst);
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
                    let (status, body) = if !denied.is_empty() && !allowed && path.contains(denied)
                    {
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

    /// A permission given later counts without a restart, and until then the
    /// Gateways say what is not read.
    #[tokio::test]
    async fn what_may_be_read_later_is_read_then() {
        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let applied = Applied::default();
        let mut s = settings(Duration::from_secs(5));
        s.look_again = Duration::from_millis(300);
        let dir = s.state_dir.clone();
        let client = api_server_until("/backendtlspolicies", allowed.clone(), false);
        let runs = follow(&client, &s, &applied);
        tokio::pin!(runs);
        let early = tokio::time::timeout(Duration::from_secs(2), &mut runs).await;
        assert!(early.is_err(), "nothing has changed: {early:?}");
        allowed.store(true, std::sync::atomic::Ordering::SeqCst);
        let ended = tokio::time::timeout(Duration::from_secs(10), runs).await;
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
        // With everything there is nothing to look for.
        let ran = tokio::time::timeout(Duration::from_secs(2), follow(&client, &s, &applied)).await;
        assert!(ran.is_err(), "still running: {ran:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[derive(Clone, Default)]
    struct Applied(Arc<std::sync::atomic::AtomicUsize>);

    impl Applier for Applied {
        async fn apply(&self, _: gc::GatewayConfig) -> Result<(), ApplyFailure> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn authority_ok(&self, _: &str) -> bool {
            true
        }
        fn certificate_ok(&self, _: &CertFiles) -> bool {
            true
        }
        fn not_valid_for(&self, _: &CertFiles, _: &[String]) -> Vec<String> {
            Vec::new()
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
            look_again: LOOK_AGAIN,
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

    /// A manifest of an older release does not grant what BackendTLSPolicy
    /// needs: the rest is served all the same.
    #[tokio::test]
    async fn policies_and_config_maps_that_may_not_be_read_do_not_stop_the_start() {
        for denied in ["/backendtlspolicies", "/configmaps"] {
            let applied = Applied::default();
            let s = settings(Duration::from_secs(5));
            let dir = s.state_dir.clone();
            let ran = tokio::time::timeout(
                Duration::from_secs(3),
                run(api_server(denied, false), s, applied.clone()),
            )
            .await;
            let _ = std::fs::remove_dir_all(dir);
            assert!(ran.is_err(), "{denied}: still running: {ran:?}");
            assert_eq!(
                applied.0.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{denied}"
            );
        }
    }

    #[test]
    fn a_policys_status_keeps_what_other_controllers_wrote_within_the_limit() {
        let ours = crate::PolicyStatus {
            gateways: (0..20)
                .map(|i| ("infra".into(), format!("gw{i}")))
                .collect(),
            conditions: vec![Condition {
                kind: "Accepted",
                status: true,
                reason: "Accepted",
                message: String::new(),
            }],
        };
        let other = json!({ "ancestorRef": { "name": "x" }, "controllerName": "example.com/other", "conditions": [] });
        let list = ancestors(std::slice::from_ref(&other), "us", Some(&ours), 3);
        assert_eq!(list.len(), 16);
        assert_eq!(list[0], other);
        assert_eq!(list[1]["ancestorRef"]["name"], "gw0");
        assert_eq!(list[1]["conditions"][0]["observedGeneration"], 3);
        // Written again it is the same, and no longer in use it goes.
        let again = ancestors(&list, "us", Some(&ours), 3);
        assert!(same_entries(&list, &again, "ancestorRef"));
        assert_eq!(ancestors(&list, "us", None, 3), vec![other]);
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
            BTreeMap::from([(("a".to_owned(), "mine".to_owned()), false)])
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
            BTreeMap::from([
                (("a".to_owned(), "elsewhere".to_owned()), false),
                (("a".to_owned(), "mine".to_owned()), false)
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

    /// A gateway that cannot listen on port 8080 and has certificates for
    /// names under `b.test` only.
    #[derive(Default)]
    struct Strict {
        asked: std::sync::Mutex<Vec<String>>,
        live: std::sync::Mutex<Option<gc::GatewayConfig>>,
    }

    impl Applier for Strict {
        async fn apply(&self, c: gc::GatewayConfig) -> Result<(), ApplyFailure> {
            if c.listeners.iter().any(|l| l.address.port() == 8080) {
                return Err(ApplyFailure::Port(8080, "in use".into()));
            }
            for cert in &c.certificates {
                if cert.hosts.iter().any(|h| !h.ends_with("b.test")) {
                    return Err(ApplyFailure::Certificate(cert.name.clone()));
                }
            }
            *self.live.lock().unwrap() = Some(c);
            Ok(())
        }
        fn authority_ok(&self, _: &str) -> bool {
            true
        }
        fn certificate_ok(&self, _: &CertFiles) -> bool {
            true
        }
        fn not_valid_for(&self, _: &CertFiles, hosts: &[String]) -> Vec<String> {
            self.asked.lock().unwrap().extend_from_slice(hosts);
            hosts
                .iter()
                .filter(|h| !h.ends_with("b.test"))
                .cloned()
                .collect()
        }
    }

    #[tokio::test]
    async fn a_listener_the_gateway_cannot_have_costs_nobody_else() {
        let meta = |ns: &str, name: &str| Meta {
            namespace: ns.into(),
            name: name.into(),
            ..Default::default()
        };
        let gateway = |ns: &str, listeners: Value| Object {
            meta: meta(ns, "gw"),
            spec: serde_json::from_value::<GatewaySpec>(
                json!({ "gatewayClassName": "ours", "listeners": listeners }),
            )
            .unwrap(),
        };
        let https = |name: &str, host: &str, secret: &str| {
            json!({ "name": name, "port": 443, "protocol": "HTTPS", "hostname": host,
                "tls": { "certificateRefs": [{ "name": secret, "namespace": "b" }] } })
        };
        // Namespace a may use b's certificates, 70 of them, and asks for a
        // name of its own with each.
        let mut wrong: Vec<Value> = (0..70)
            .map(|i| https(&format!("x{i}"), &format!("x{i}.a.test"), &format!("s{i}")))
            .collect();
        wrong.push(json!({ "name": "taken", "port": 8080, "protocol": "HTTP" }));
        let mut c = Cluster {
            classes: vec![Object {
                meta: meta("", "ours"),
                spec: GatewayClassSpec {
                    controller_name: "example.test/gateway".into(),
                },
            }],
            gateways: vec![
                gateway("a", json!(wrong)),
                gateway("b", json!([https("web", "www.b.test", "s0")])),
            ],
            grants: vec![Object {
                meta: meta("b", "a"),
                spec: serde_json::from_value(json!({
                    "from": [{ "group": GROUP, "kind": "Gateway", "namespace": "a" }],
                    "to": [{ "group": "", "kind": "Secret" }] }))
                .unwrap(),
            }],
            ..Default::default()
        };
        for i in 0..70 {
            let file = |end: &str| format!("/state/b/s{i}.{end}").into();
            c.secrets.insert(
                ("b".into(), format!("s{i}")),
                CertFiles {
                    cert_path: file("crt"),
                    key_path: file("key"),
                },
            );
        }
        let gw = Strict::default();
        let options = settings(START_LIMIT).options;
        let mut checked = CheckedCertificates::default();
        let mut last = None;
        for _ in 0..2 {
            let mut left_out = checked.left_out(&c, &gw);
            assert!(left_out.secrets.is_empty());
            let t = apply(&options, &c, &gw, &mut last, &mut left_out)
                .await
                .expect("applied");
            assert_eq!(left_out.ports, BTreeSet::from([8080]));
            let live = gw.live.lock().unwrap().clone().expect("live");
            assert_eq!(live.listeners.len(), 1);
            assert_eq!(live.certificates.len(), 1);
            assert_eq!(live.certificates[0].hosts, ["www.b.test"]);
            let said = |ns: &str, listener: &str| {
                let gateways = &t.status.gateways;
                let (_, g) = gateways.iter().find(|(k, _)| k.0 == ns).expect("status");
                let l = g.listeners.iter().find(|l| l.name == listener).unwrap();
                format!("{:?}", l.conditions)
            };
            assert!(said("a", "x0").contains("not valid for 'x0.a.test'"));
            assert!(said("a", "taken").contains("PortUnavailable"));
            assert!(!said("b", "web").contains("InvalidCertificateRef"));
        }
        // Each name was looked at once.
        assert_eq!(gw.asked.lock().unwrap().len(), 71);
        // What changes is looked at again, nothing else.
        c.gateways[1].spec.listeners[0].hostname = Some("new.b.test".into());
        assert!(
            !checked
                .left_out(&c, &gw)
                .hosts
                .iter()
                .any(|(_, h)| h == "new.b.test")
        );
        assert_eq!(gw.asked.lock().unwrap().len(), 72);
    }

    #[test]
    fn what_is_served_is_read_from_the_statuses_of_this_controller() {
        let says = |status: &str, message: &str| {
            json!([{ "type": "Accepted", "status": "True", "message": "z.test" },
                   { "type": "ployrix.dev/Serves", "status": status, "message": message }])
        };
        let mut raw = Raw::default();
        let mut add = |kind: &'static str, name: &str, status: Value| {
            let o: DynamicObject = serde_json::from_value(json!({
                "metadata": { "namespace": "a", "name": name }, "status": status
            }))
            .expect("object");
            let of = (kind, "a".to_owned(), name.to_owned());
            raw.objects.insert(of, Arc::new(o));
        };
        add(
            "Gateway",
            "gw",
            json!({ "listeners": [
                { "name": "web", "conditions": says("True", "HTTP on port 80 (me)") },
                { "name": "shut", "conditions": says("False", "HTTP on port 81 (me)") },
                { "name": "theirs", "conditions": says("True", "HTTP on port 82 (other)") },
                { "name": "none" }
            ] }),
        );
        add("Gateway", "new", json!({}));
        add(
            "HTTPRoute",
            "r",
            json!({ "parents": [
                { "controllerName": "me", "conditions": says("True", "a.test, b.test") },
                { "controllerName": "me", "conditions": says("False", "c.test") },
                { "controllerName": "other", "conditions": says("True", "d.test") }
            ] }),
        );
        let got = serving(&raw, "me");
        let of = |l: &str| (("a".to_owned(), "gw".to_owned()), l.to_owned());
        assert_eq!(
            got.listeners,
            BTreeMap::from([
                (of("web"), "HTTP on port 80".to_owned()),
                (of("shut"), "HTTP on port 81".to_owned())
            ])
        );
        let route = ("HTTPRoute", "a".to_owned(), "r".to_owned());
        let hosts = ["a.test", "b.test", "c.test"].map(str::to_owned).to_vec();
        assert_eq!(got.routes, BTreeMap::from([(route, hosts)]));
    }

    #[test]
    fn a_certificate_in_use_stays_whatever_others_grow_to() {
        let dir = std::env::temp_dir().join(format!("pgk-grow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let per = NAMESPACE_SECRET_BYTES / MAX_SECRET_BYTES;
        let full = MAX_TOTAL_SECRET_BYTES / NAMESPACE_SECRET_BYTES;
        let names: Vec<String> = (0..per).map(|i| format!("s{i:02}")).collect();
        let spaces: Vec<String> = (0..full).map(|i| format!("t{i}")).collect();
        let mut wanted: Vec<(&str, Vec<&str>)> = (spaces.iter())
            .map(|ns| (ns.as_str(), names.iter().map(String::as_str).collect()))
            .collect();
        wanted.push(("z", vec!["own"]));
        let mut c = with_secrets(wanted);
        let (store, mut writer) = reflector::store::<Secret>();
        let mut fill = |size: usize| {
            let theirs = spaces
                .iter()
                .flat_map(|ns| names.iter().map(move |n| (ns.as_str(), n.as_str())));
            for (ns, n) in theirs.chain([("z", "own")]) {
                let (size, since) = if ns == "z" { (6_000, 9) } else { (size, 1) };
                let mut s = tls_secret(ns, n, size);
                s.metadata.creation_timestamp = k8s_openapi::jiff::Timestamp::from_second(since)
                    .ok()
                    .map(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time);
                writer.apply_watcher_event(&watcher::Event::Apply(s));
            }
        };
        let own = ("z".to_owned(), "own".to_owned());
        fill(1_000);
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        assert_eq!(files.len(), per * full + 1);
        // All of them grow to the most there may be.
        fill(MAX_SECRET_BYTES - 3);
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        assert!(files.contains_key(&own) && files.len() >= per * full - 1);
        // A new pod has no files: by age alone the space would be used up.
        std::fs::remove_dir_all(&dir).expect("removed");
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        assert!(!files.contains_key(&own));
        for g in &c.gateways {
            for l in &g.spec.listeners {
                let of = (g.meta.namespace.clone(), g.meta.name.clone());
                let said = (of, l.name.clone());
                let what = translate::serves_with(&g.meta.namespace, l);
                c.serving.listeners.insert(said, what);
            }
        }
        std::fs::remove_dir_all(&dir).expect("removed");
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        assert!(files.contains_key(&own));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_namespace_never_takes_the_others_certificates_away() {
        let dir = std::env::temp_dir().join(format!("pgk-share-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let many: Vec<String> = (0..40).map(|i| format!("s{i:02}")).collect();
        let names: Vec<&str> = many.iter().map(String::as_str).collect();
        let c = with_secrets(vec![("a", names.clone()), ("b", vec!["old", "new"])]);
        let (store, mut writer) = reflector::store::<Secret>();
        let mut add = |ns: &str, name: &str, size: usize, since: i64| {
            let mut s = tls_secret(ns, name, size);
            s.metadata.creation_timestamp = k8s_openapi::jiff::Timestamp::from_second(since)
                .ok()
                .map(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time);
            writer.apply_watcher_event(&watcher::Event::Apply(s));
        };
        add("b", "old", 10, 100);
        for n in &names {
            add("a", n, MAX_SECRET_BYTES - 3, 200);
        }
        let files = write_secrets(&dir, &store, &c, "me").expect("written");
        let of = |files: &BTreeMap<Key, CertFiles>, ns: &str| -> Vec<String> {
            files
                .keys()
                .filter(|k| k.0 == ns)
                .map(|k| k.1.clone())
                .collect()
        };
        // As much as its share holds.
        let share = NAMESPACE_SECRET_BYTES / MAX_SECRET_BYTES;
        assert_eq!(of(&files, "a"), names[..share]);
        assert_eq!(of(&files, "b"), ["old"]);
        // What is in use stays, renewed or not, whatever is older.
        add("b", "new", 10, 300);
        add("a", "s00", MAX_SECRET_BYTES - 4, 200);
        add("a", "s39", MAX_SECRET_BYTES - 3, 1);
        let again = write_secrets(&dir, &store, &c, "me").expect("written");
        assert_eq!(of(&again, "a"), names[..share]);
        assert_eq!(of(&again, "b"), ["new", "old"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cluster whose Gateways ask for these Secrets.
    fn with_secrets(gateways: Vec<(&str, Vec<&str>)>) -> Cluster {
        let meta = |ns: &str, name: &str| Meta {
            namespace: ns.into(),
            name: name.into(),
            ..Default::default()
        };
        Cluster {
            classes: vec![Object {
                meta: meta("", "ours"),
                spec: GatewayClassSpec {
                    controller_name: "me".into(),
                },
            }],
            gateways: (gateways.into_iter())
                .map(|(ns, secrets)| Object {
                    meta: meta(ns, "gw"),
                    spec: serde_json::from_value::<GatewaySpec>(json!({
                        "gatewayClassName": "ours",
                        "listeners": secrets.iter().enumerate().map(|(i, s)| json!({
                            "name": format!("l{i}"), "port": 443, "protocol": "HTTPS",
                            "hostname": format!("h{i}.{ns}.test"),
                            "tls": { "certificateRefs": [{ "name": s }] }
                        })).collect::<Vec<_>>()
                    }))
                    .unwrap(),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn tls_secret(ns: &str, name: &str, size: usize) -> Secret {
        use k8s_openapi::ByteString;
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
    }

    #[test]
    fn one_secret_never_costs_the_others() {
        let dir = std::env::temp_dir().join(format!(
            "pgk-w-{}-{}",
            std::process::id(),
            content_id(b"w", b"")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let long = "s".repeat(253);
        let c = with_secrets(vec![
            ("a", vec![long.as_str(), "big", "fine"]),
            ("b", vec!["blocked"]),
        ]);
        let secret = tls_secret;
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
            assert!(n < 100, "file names do not grow with Secret names: {n}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
