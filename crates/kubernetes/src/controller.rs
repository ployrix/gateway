//! Watches a cluster and keeps a gateway in step with its Gateway API
//! objects and Ingresses (feature `controller`).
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

pub use crate::ingress_status::{Address, Held};
pub use {k8s_openapi, kube};

use crate::ingress;
use crate::ingress_status::{self as about, Told};
use crate::model::*;
use crate::read::Read;
use crate::translate::{
    self, Condition, GatewayStatus, Key, LeftOut, Options, RouteKind, RouteParentStatus,
    Translation, digest, host_in,
};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, Service as K8sService};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointSlice as K8sSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{ApiResource, GroupVersionKind, ListParams, PartialObjectMeta, Patch, PatchParams};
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
use std::time::{Duration, Instant};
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
    /// Write status to GatewayClasses, Gateways, routes and Ingresses, and
    /// what goes with it.
    pub write_status: bool,
    /// Where visitors reach the gateway, for the status of Gateways and
    /// Ingresses. Empty: the addresses of its LoadBalancer Service.
    pub addresses: Vec<Address>,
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

const INGRESS_GROUP: &str = "networking.k8s.io";
const INGRESS: &str = "Ingress";
const INGRESS_CLASS: &str = "IngressClass";

/// What is watched as it is: (group, kind, version, required). The kinds of
/// Ingress come first: with them a cluster needs no Gateway API.
const KINDS: [(&str, &str, &str, bool); 11] = [
    (INGRESS_GROUP, INGRESS_CLASS, "v1", false),
    (INGRESS_GROUP, INGRESS, "v1", false),
    (GROUP, "GatewayClass", "v1", true),
    (GROUP, "Gateway", "v1", true),
    (GROUP, "HTTPRoute", "v1", true),
    (GROUP, "GRPCRoute", "v1", false),
    (GROUP, "ReferenceGrant", "v1beta1", false),
    (GROUP, "TLSRoute", "v1alpha2", false),
    (GROUP, "TCPRoute", "v1alpha2", false),
    (GROUP, BACKEND_TLS, "v1", false),
    (GROUP, BACKEND_TLS, "v1alpha3", false),
];

fn resource(group: &str, kind: &str, version: &str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind))
}

struct Watched {
    dynamic: BTreeMap<&'static str, (ApiResource, Store<Read>)>,
    services: Store<K8sService>,
    slices: Store<K8sSlice>,
    secrets: Store<Secret>,
    namespaces: Store<Namespace>,
    /// Which ConfigMaps there are and their versions, never what is in
    /// them; None when no BackendTLSPolicy can name one.
    config_maps: Option<Store<PartialObjectMeta<ConfigMap>>>,
    /// The one with the host names of Ingresses ([`Held`]).
    held: Option<Store<ConfigMap>>,
    backend_tls_unread: bool,
}

impl Watched {
    /// About how many bytes what [`objects`] does not read takes, and once
    /// more as the [`Cluster`] of a translation: what is left is for routes.
    /// Every replica has to find the same, so it is not asked of the system.
    fn size(&self) -> usize {
        let services = self.services.state().into_iter().map(|s| {
            let ports = s.spec.iter().flat_map(|s| &s.ports).flatten().count();
            size_of_meta(&s.metadata) + 1_024 + ports * 384
        });
        let slices = self
            .slices
            .state()
            .into_iter()
            .map(|s| size_of_meta(&s.metadata) + s.endpoints.len() * 768 + 256);
        let secrets = self.secrets.state().into_iter().map(|s| {
            let data = s.data.iter().flatten().map(|(_, v)| v.0.len());
            size_of_meta(&s.metadata) + 1_024 + data.sum::<usize>()
        });
        let namespaces = self.namespaces.state().into_iter();
        let namespaces = namespaces.map(|n| size_of_meta(&n.metadata) + 256);
        let maps = self.config_maps.iter().flat_map(Store::state);
        let maps = maps.map(|m| size_of_meta(&m.metadata));
        (services.chain(slices))
            .chain(secrets)
            .chain(namespaces)
            .chain(maps)
            .sum()
    }
}

/// An object without its data.
fn size_of_meta(m: &ObjectMeta) -> usize {
    2_048 + size_of_texts(m.annotations.as_ref()) + size_of_texts(m.labels.as_ref())
}

fn size_of_texts(of: Option<&BTreeMap<String, String>>) -> usize {
    of.map_or(0, |t| {
        size_of_map(t.iter().map(|(k, v)| k.len() + v.len() + 32), t.len())
    })
}

/// A map has its entries in nodes of eleven, about two thirds full.
fn size_of_map(entries: impl Iterator<Item = usize>, len: usize) -> usize {
    entries.sum::<usize>() + len.div_ceil(7) * 640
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
                let api: Api<Read> = Api::all_with(client.clone(), ar);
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

/// An object has up to 1.5 MB, and an answer of the API server is in memory
/// as a whole before it is read.
fn listing() -> watcher::Config {
    watcher::Config::default().page_size(100)
}

fn watch<K>(
    api: Api<K>,
    cfg: watcher::Config,
    dyntype: K::DynamicType,
    changed: &Arc<Notify>,
    tasks: &mut tokio::task::JoinSet<()>,
    what: &'static str,
    trim: fn(&mut K),
) -> Store<K>
where
    K: Resource + Clone + serde::de::DeserializeOwned + Debug + Send + Sync + 'static,
    K::DynamicType: Eq + Hash + Clone + Send + Sync,
{
    let writer = Writer::new(dyntype);
    let reader = writer.as_reader();
    let changed = changed.clone();
    // What nothing here reads is most of an object.
    let events = watcher(api, cfg).default_backoff().modify(move |o| {
        o.meta_mut().managed_fields = None;
        if let Some(a) = &mut o.meta_mut().annotations {
            a.remove("kubectl.kubernetes.io/last-applied-configuration");
        }
        trim(o);
    });
    let stream = reflector::reflector(writer, events);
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
/// Gateway API resource is missing and Ingresses cannot be read either, the API cannot be reached at start, or
/// the first listing is not complete within [`Settings::start_limit`]; its
/// watches have ended then, so it can be called again, with what it `held`.
pub async fn run(
    client: Client,
    settings: Settings,
    applier: impl Applier,
    held: &mut Held,
) -> Result<(), Error> {
    loop {
        follow(&client, &settings, &applier, held).await?;
    }
}

/// Keeps the gateway as the cluster says. Returns when something it could
/// not watch can be.
async fn follow(
    client: &Client,
    settings: &Settings,
    applier: &impl Applier,
    held: &mut Held,
) -> Result<(), Error> {
    let changed = Arc::new(Notify::new());
    let map_changed = Arc::new(Notify::new());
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
    for (group, kind, version, required) in KINDS {
        if dynamic.contains_key(kind) {
            continue;
        }
        let ar = resource(group, kind, version);
        let api: Api<Read> = Api::all_with(client.clone(), &ar);
        match tokio::time::timeout_at(deadline, api.list(&probe()))
            .await
            .map_err(|_| not_listed(kind.into()))?
        {
            Ok(_) => {}
            Err(kube::Error::Api(e)) if e.code == 404 => {
                if required && !dynamic.contains_key(INGRESS) {
                    return Err(Error::MissingCrd(format!("{group}/{version} {kind}")));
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
            Err(kube::Error::Api(e)) if e.code == 403 && group == INGRESS_GROUP => {
                tracing::warn!(kind, error = %e, "may not be read, so no Ingress is served; apply the current manifest's ClusterRole");
                absent.kinds.push(ar);
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        let store = watch(
            api,
            listing(),
            ar.clone(),
            &changed,
            &mut tasks,
            kind,
            |_| {},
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
                listing(),
                (),
                &changed,
                &mut tasks,
                "ConfigMap",
                |_| {},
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
    let ingresses = dynamic.contains_key(INGRESS) && dynamic.contains_key(INGRESS_CLASS);
    let held_map = if ingresses && settings.write_status {
        let api: Api<ConfigMap> = Api::default_namespaced(client.clone());
        let one = format!("metadata.name={}", about::CONFIG_MAP);
        let probe = ListParams::default().fields(&one);
        match tokio::time::timeout_at(deadline, api.list(&probe))
            .await
            .map_err(|_| not_listed("ConfigMap".into()))?
        {
            Ok(_) => Some(watch(
                api,
                listing().fields(&one),
                (),
                &map_changed,
                &mut tasks,
                "ConfigMap",
                |_| {},
            )),
            Err(kube::Error::Api(e)) if e.code == 403 => None,
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };
    let w = Watched {
        dynamic,
        config_maps,
        held: held_map,
        backend_tls_unread,
        services: watch(
            Api::all(client.clone()),
            listing(),
            (),
            &changed,
            &mut tasks,
            "Service",
            |_| {},
        ),
        slices: watch(
            Api::all(client.clone()),
            listing(),
            (),
            &changed,
            &mut tasks,
            "EndpointSlice",
            |s| {
                for e in &mut s.endpoints {
                    *e = Endpoint {
                        addresses: std::mem::take(&mut e.addresses),
                        conditions: e.conditions.take(),
                        ..Default::default()
                    };
                }
            },
        ),
        secrets: watch(
            Api::all(client.clone()),
            listing().fields("type=kubernetes.io/tls"),
            (),
            &changed,
            &mut tasks,
            "Secret",
            |s| {
                if let Some(data) = &mut s.data {
                    data.retain(|k, _| k == "tls.crt" || k == "tls.key");
                }
            },
        ),
        namespaces: watch(
            Api::all(client.clone()),
            listing(),
            (),
            &changed,
            &mut tasks,
            "Namespace",
            |_| {},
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
            } && match &w.held {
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
    let controller = settings.options.controller_name.as_str();
    tracing::info!(
        controller,
        gateways = w.dynamic.contains_key("Gateway"),
        ingresses,
        "cluster listed; serving it"
    );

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
    let mut told = Told::default();
    let (mut full, mut lost) = (false, false);
    let mut linger = Linger::default();
    // What the last round said each listener and route has.
    let mut given: Option<(Listeners, Lists)> = None;
    loop {
        linger.look(&w, Instant::now());
        let (mut cluster, raw) = snapshot(&w, &linger, controller);
        // Without statuses those there are are of an earlier run and do not
        // change any more.
        if settings.write_status || given.is_none() {
            cluster.serving = serving(&raw, controller);
        }
        // One that was made anew has no status yet.
        for (of, what) in given.iter().flat_map(|(listeners, _)| listeners) {
            let said = cluster.serving.listeners.entry(of.clone());
            said.or_insert_with(|| what.clone());
        }
        tracing::debug!(bytes = cluster.size, "memory of the cluster's objects");
        let large = cluster.size as u64 > settings.options.memory / 2;
        if large && !std::mem::replace(&mut full, large) {
            tracing::warn!(
                objects_mib = cluster.size >> 20,
                limit_mib = settings.options.memory >> 20,
                "the cluster's objects take more than half of the memory this process may use, so few routes fit; give the pod more"
            );
        }
        full = large;
        let map = w.held.as_ref().and_then(|s| s.state().pop());
        let (hosts, unsure) = held.read(map.as_deref(), controller);
        cluster.serving.unsure = unsure;
        let of_routes = given.iter().flat_map(|(_, routes)| routes);
        with_known(&mut cluster.serving, hosts, of_routes);
        match write_secrets(&tls_dir, &w.secrets, &cluster, controller) {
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
        let mut left_out = checked.left_out(&cluster, controller, applier);
        if let Some(mut t) = apply(
            &settings.options,
            &cluster,
            applier,
            &mut last,
            &mut left_out,
        )
        .await
        {
            if t.names_lost && !lost {
                tracing::warn!(
                    limit_mib = settings.options.memory >> 20,
                    "no room for all host names that are served: nothing is served for every host, as their visitors would come there; give the pod more memory"
                );
            }
            lost = t.names_lost;
            let mut oldest: Vec<&Meta> = cluster.ingresses.iter().map(|i| &i.meta).collect();
            oldest.sort_by_key(|m| translate::age(m));
            let oldest: Vec<Key> = (oldest.iter())
                .map(|m| (m.namespace.clone(), m.name.clone()))
                .collect();
            // The rest is not needed any more, and takes much memory.
            drop(cluster);
            if settings.write_status {
                let addresses = if settings.addresses.is_empty() {
                    about::addresses(
                        &w.services.state(),
                        &w.slices.state(),
                        client.default_namespace(),
                        &settings.options.own_ips,
                    )
                } else {
                    settings.addresses.clone()
                };
                write_status(client, controller, &raw, &t, &addresses).await;
                let ingresses = &mut t.status.ingresses;
                held.keep(ingresses);
                held.write(client, map.as_deref(), controller, &oldest, &t.refused)
                    .await;
                let due = told.due(ingresses, controller, &now(), |k| {
                    raw.get(INGRESS, k)?.metadata.uid.clone()
                });
                if !due.is_empty() {
                    tasks.spawn(told.write(client, due));
                }
            } else {
                held.keep(&mut t.status.ingresses);
            }
            given = Some((
                served_listeners(&t.status.gateways, controller),
                translate::served_lists(std::mem::take(&mut t.status.routes)),
            ));
        } else {
            let of_ingresses =
                |((kind, ns, name), hosts)| (kind == INGRESS).then_some(((ns, name), hosts));
            held.again(cluster.serving.routes.into_iter().filter_map(of_ingresses));
        }
        // What this process wrote itself is nothing new.
        let foreign = async {
            loop {
                map_changed.notified().await;
                let map = w.held.as_ref().and_then(|s| s.state().pop());
                if !held.has_read(map.as_deref(), controller) {
                    break;
                }
            }
        };
        let now = Instant::now();
        let lingers = (linger.until()).map(|at| at.saturating_duration_since(now));
        tokio::select! {
            () = changed.notified() => {}
            () = foreign => {}
            // The port may be free by then; nothing else would tell.
            () = tokio::time::sleep(PORT_AGAIN), if !left_out.ports.is_empty() => {}
            () = tokio::time::sleep(about::SAY_AGAIN), if told.any() => {}
            () = tokio::time::sleep(lingers.unwrap_or_default()), if lingers.is_some() => {}
            () = tokio::time::sleep(about::WRITE_EVERY), if held.waits() => {}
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
    /// listeners and Ingresses the certificates of the others are not valid
    /// for: found before applying, so that a listener with the wrong one
    /// costs nobody else that Secret, or the configuration.
    fn left_out(&mut self, c: &Cluster, controller: &str, applier: &impl Applier) -> LeftOut {
        self.0
            .retain(|p, _| c.secrets.values().any(|f| f.cert_path == *p));
        let ingresses = translate::ingress_secrets(c, controller);
        let mut hosts: BTreeMap<Key, BTreeSet<&str>> = BTreeMap::new();
        for (key, (_, of)) in &ingresses {
            hosts.insert(key.clone(), of.iter().map(String::as_str).collect());
        }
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
                tracing::warn!(namespace = %key.0, secret = %key.1, %host, "the certificate is not valid for the host name; leaving that out");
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
        let mut again = false;
        for (key, hosts) in &t.told {
            let files = cluster.secrets.get(key);
            for h in files.map_or_else(Vec::new, |f| applier.not_valid_for(f, hosts)) {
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
    objects: BTreeMap<(&'static str, String, String), Arc<Read>>,
    /// About how many bytes the objects take ([`Watched::size`]).
    size: usize,
}

impl Raw {
    fn get(&self, kind: &'static str, key: &Key) -> Option<&Arc<Read>> {
        self.objects.get(&(kind, key.0.clone(), key.1.clone()))
    }
}

fn meta_of(o: &Read) -> Meta {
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

/// How long what Ingresses and routes hang on is taken as there after it was
/// deleted.
const LINGER: Duration = Duration::from_secs(10);
const LINGERS: [&str; 3] = ["GatewayClass", "Gateway", INGRESS_CLASS];
/// So many of a kind in one namespace: who makes and deletes them in turn
/// would fill the memory.
const MAX_GONE: usize = 32;

type Named = (&'static str, Key);

/// The Gateways and classes that were deleted a moment ago. `kubectl replace
/// --force` and the like delete them and make them anew: what is served
/// through them goes on, and nobody else gets the host names in between.
#[derive(Default)]
struct Linger {
    there: BTreeMap<Named, Arc<Read>>,
    gone: BTreeMap<Named, (Arc<Read>, Instant)>,
}

impl Linger {
    fn look(&mut self, w: &Watched, now: Instant) {
        let mut there = BTreeMap::new();
        for kind in LINGERS {
            for o in w.dynamic.get(kind).iter().flat_map(|(_, all)| all.state()) {
                let meta = meta_of(&o);
                there.insert((kind, (meta.namespace, meta.name)), o);
            }
        }
        self.gone
            .retain(|of, (_, since)| !there.contains_key(of) && now - *since < LINGER);
        for (of, o) in std::mem::take(&mut self.there) {
            let same = |(kind, (ns, _)): &&Named| *kind == of.0 && *ns == of.1.0;
            if !there.contains_key(&of) && self.gone.keys().filter(same).count() < MAX_GONE {
                let (kind, (namespace, name)) = &of;
                tracing::info!(kind, %namespace, %name, "deleted: what it serves ends in ten seconds, unless it is made anew");
                self.gone.insert(of, (o, now));
            }
        }
        self.there = there;
    }

    /// All of a kind, and whether they are still there. A round asks here and
    /// not the stores again: they go on meanwhile, and one that was deleted
    /// just then would be missing.
    fn all(&self, kind: &str) -> Vec<(Arc<Read>, bool)> {
        let there = self.there.iter().map(|(of, o)| (of, (o.clone(), true)));
        let gone = (self.gone.iter()).map(|(of, (o, _))| (of, (o.clone(), false)));
        let of_kind = there.chain(gone).filter(|(of, _)| of.0 == kind);
        of_kind.map(|(_, o)| o).collect()
    }

    #[cfg(test)]
    fn seen(w: &Watched) -> Self {
        let mut linger = Self::default();
        linger.look(w, Instant::now());
        linger
    }

    /// When the first of them is over.
    fn until(&self) -> Option<Instant> {
        self.gone.values().map(|(_, since)| *since + LINGER).min()
    }
}

/// The objects of a kind. Those that are not for this controller (`ours`)
/// are not taken into the [`Cluster`] and count what their text takes; the
/// others that and what is read from it. The status of these is written here
/// and depends on what fits: it counts the same whatever it says.
fn objects<S: serde::de::DeserializeOwned>(
    w: &Watched,
    kind: &'static str,
    linger: &Linger,
    raw: &mut Raw,
    ours: impl Fn(&Read, &S) -> bool,
) -> Vec<Object<S>> {
    let Some((resource, store)) = w.dynamic.get(kind) else {
        return Vec::new();
    };
    raw.resources.insert(kind, resource.clone());
    let mut out = Vec::new();
    let all = match LINGERS.contains(&kind) {
        true => linger.all(kind),
        false => store.state().into_iter().map(|o| (o, true)).collect(),
    };
    for (o, there) in all {
        let meta = meta_of(&o);
        let (spec, status) = o.len();
        let mut size = spec + status;
        match o.spec::<S>() {
            Ok(read) => {
                // (There is no status to write to one that is gone.)
                if there {
                    let of = (kind, meta.namespace.clone(), meta.name.clone());
                    raw.objects.insert(of, o.clone());
                }
                if ours(&o, &read) {
                    size = 6 * spec + 1_024;
                    out.push(Object { meta, spec: read });
                }
            }
            Err(e) => {
                tracing::warn!(kind, namespace = %meta.namespace, name = %meta.name, error = %e, "spec not understood; ignored")
            }
        }
        raw.size += size_of_meta(&o.metadata) + size;
    }
    out
}

/// The Ingresses of `classes`, with their annotations.
fn ingresses(
    w: &Watched,
    linger: &Linger,
    raw: &mut Raw,
    classes: &BTreeSet<&str>,
) -> Vec<Ingress> {
    let all: Vec<Object<IngressSpec>> =
        objects(w, INGRESS, linger, raw, |o, spec: &IngressSpec| {
            let class = ingress::class(o.metadata.annotations.as_ref(), spec);
            class.is_some_and(|c| classes.contains(c))
        });
    let mut copied = 0;
    let with = |o: Object<IngressSpec>| {
        let key = (o.meta.namespace.clone(), o.meta.name.clone());
        let read = raw.get(INGRESS, &key);
        let annotations = read.and_then(|r| r.metadata.annotations.clone());
        // These are there twice then.
        copied += size_of_texts(annotations.as_ref());
        Ingress {
            meta: o.meta,
            annotations: annotations.unwrap_or_default(),
            spec: o.spec,
        }
    };
    let all = all.into_iter().map(with).collect();
    raw.size += copied;
    all
}

fn snapshot(w: &Watched, linger: &Linger, controller: &str) -> (Cluster, Raw) {
    let mut raw = Raw::default();
    let classes = objects(
        w,
        "GatewayClass",
        linger,
        &mut raw,
        |_, _: &GatewayClassSpec| true,
    );
    let ours = |k: &&Object<GatewayClassSpec>| k.spec.controller_name == controller;
    let of_ours = classes.iter().filter(ours).map(|k| k.meta.name.as_str());
    let of_ours: BTreeSet<&str> = of_ours.collect();
    let gateways = objects(w, "Gateway", linger, &mut raw, |_, g: &GatewaySpec| {
        of_ours.contains(g.gateway_class_name.as_str())
    });
    let there = gateways.iter().map(|g: &Object<GatewaySpec>| &g.meta);
    let there: BTreeSet<Key> = there
        .map(|m| (m.namespace.clone(), m.name.clone()))
        .collect();
    // A route of another controller's Gateways alone is nothing to us.
    let named = |o: &Read, parents: &[ParentRef]| {
        let ns = o.metadata.namespace.as_deref().unwrap_or_default();
        let mut all = parents.iter().filter_map(|p| translate::parent_of(p, ns));
        all.any(|p| there.contains(&p))
    };
    let ingress_classes = objects(
        w,
        INGRESS_CLASS,
        linger,
        &mut raw,
        |_, _: &IngressClassSpec| true,
    );
    let ours = |k: &&Object<IngressClassSpec>| k.spec.controller == controller;
    let of_ours = ingress_classes.iter().filter(ours);
    let of_ours = of_ours.map(|k| k.meta.name.as_str()).collect();
    let mut c = Cluster {
        http_routes: objects(w, "HTTPRoute", linger, &mut raw, |o, r: &HttpRouteSpec| {
            named(o, &r.parent_refs)
        }),
        grpc_routes: objects(w, "GRPCRoute", linger, &mut raw, |o, r: &GrpcRouteSpec| {
            named(o, &r.parent_refs)
        }),
        tls_routes: objects(w, "TLSRoute", linger, &mut raw, |o, r: &StreamRouteSpec| {
            named(o, &r.parent_refs)
        }),
        tcp_routes: objects(w, "TCPRoute", linger, &mut raw, |o, r: &StreamRouteSpec| {
            named(o, &r.parent_refs)
        }),
        grants: objects(w, "ReferenceGrant", linger, &mut raw, |_, _| true),
        backend_tls: objects(w, BACKEND_TLS, linger, &mut raw, |_, _| true),
        backend_tls_unread: w.backend_tls_unread,
        ingresses: ingresses(w, linger, &mut raw, &of_ours),
        ..Default::default()
    };
    (c.classes, c.ingress_classes, c.gateways) = (classes, ingress_classes, gateways);
    c.size = raw.size + w.size();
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

/// What the statuses say each listener has.
type Listeners = BTreeMap<(Key, String), String>;

fn served_listeners(gateways: &BTreeMap<Key, GatewayStatus>, controller: &str) -> Listeners {
    let ours = format!(" ({controller})");
    let mut out = Listeners::new();
    for (gateway, status) in gateways {
        for l in &status.listeners {
            let said = l.conditions.iter().find(|c| c.kind == translate::SERVES);
            if let Some(what) = said.and_then(|c| c.message.strip_suffix(&ours)) {
                out.insert((gateway.clone(), l.name.clone()), what.to_owned());
            }
        }
    }
    out
}

/// What they say each route has.
type Lists = BTreeMap<(&'static str, String, String), Vec<String>>;

/// Adds what Ingresses have (`of_ingresses`), and what the last round gave to
/// routes and no status says: a status may not be written yet, and a route
/// takes its own along when it is deleted. (Others of its namespace may ask
/// for the same, with a new name.)
fn with_known<'a>(
    serving: &mut Serving,
    of_ingresses: impl IntoIterator<Item = (Key, Vec<String>)>,
    of_routes: impl IntoIterator<Item = (&'a (&'static str, String, String), &'a Vec<String>)>,
) {
    for ((ns, name), hosts) in of_ingresses {
        serving.routes.insert((INGRESS, ns, name), hosts);
    }
    let mut unsaid: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for (of, lists) in of_routes {
        let given: Vec<String> = (lists.iter())
            .flat_map(|l| translate::listed_hosts(l))
            .collect();
        match serving.routes.get_mut(of) {
            Some(said) if *said == given => {}
            Some(said) => {
                let of_status: BTreeSet<&str> = said.iter().map(|h| host_in(h)).collect();
                let (both, new): (Vec<_>, Vec<_>) =
                    (given.into_iter()).partition(|h| of_status.contains(host_in(h)));
                translate::both_know(said, both);
                for h in new {
                    let at = unsaid.entry(host_in(&h).to_owned()).or_default();
                    at.push((of, h));
                }
            }
            None => {
                for h in given {
                    let at = unsaid.entry(host_in(&h).to_owned()).or_default();
                    at.push((of, h));
                }
            }
        }
    }
    if unsaid.is_empty() {
        return;
    }
    // Not what a status says is another's since; a port of a host may be new
    // to its namespace.
    for ((_, ns, _), all) in &serving.routes {
        for h in all.iter().map(|h| host_in(h)) {
            if let Some(of) = unsaid.get_mut(h) {
                of.retain(|((_, of, _), _)| of == ns && !h.starts_with("*:"));
            }
        }
    }
    for (of, h) in unsaid.into_values().flatten() {
        serving.routes.entry(of.clone()).or_default().push(h);
    }
}

/// What the statuses this controller wrote say is served.
fn serving(raw: &Raw, controller: &str) -> Serving {
    let mut out = Serving::default();
    let list = |o: &Read, at: &str| -> Vec<Value> {
        match o.status().get_mut(at).map(Value::take) {
            Some(Value::Array(all)) => all,
            _ => Vec::new(),
        }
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
            for l in list(o, "listeners") {
                let what = said(&l).and_then(|m| m.strip_suffix(&ours).map(str::to_owned));
                if let (Some(n), Some(m)) = (l["name"].as_str(), what) {
                    let gateway = (ns.clone(), name.clone());
                    out.listeners.insert((gateway, n.to_owned()), m);
                }
            }
            continue;
        }
        // Ingresses have no such status: theirs is in the ConfigMap.
        if *kind == INGRESS {
            continue;
        }
        let parents = list(o, "parents").into_iter();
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

/// Secrets named by listeners of Gateways and by Ingresses of this
/// controller's classes, and whether one of these is served already: no
/// other private key is written to disk.
fn referenced_secrets(c: &Cluster, controller: &str) -> BTreeMap<Key, bool> {
    let ours: BTreeSet<&str> = c
        .classes
        .iter()
        .filter(|k| k.spec.controller_name == controller)
        .map(|k| k.meta.name.as_str())
        .collect();
    let mut out: BTreeMap<Key, bool> = (translate::ingress_secrets(c, controller).into_iter())
        .map(|(key, (served, _))| (key, served))
        .collect();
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
async fn patch(client: &Client, raw: &Raw, kind: &'static str, o: &Read, status: Value) {
    let ns = o.metadata.namespace.as_deref().unwrap_or_default();
    let name = o.metadata.name.as_deref().unwrap_or_default();
    let Some(version_of_read) = o.metadata.resource_version.as_deref() else {
        return;
    };
    let Some(ar) = raw.resources.get(kind) else {
        return;
    };
    let api: Api<Read> = if ns.is_empty() {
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

async fn write_status(
    client: &Client,
    controller: &str,
    raw: &Raw,
    t: &Translation,
    addresses: &[Address],
) {
    for (key, st) in &t.status.ingresses {
        let Some(o) = raw.get(INGRESS, key) else {
            continue;
        };
        let new: Vec<Value> = match st.served {
            true if addresses.is_empty() => continue,
            true => addresses.iter().map(Address::of_ingress).collect(),
            false => Vec::new(),
        };
        let old = o.status();
        let old = old.pointer("/loadBalancer/ingress");
        let old = old.and_then(Value::as_array).cloned().unwrap_or_default();
        if old != new {
            let status = json!({ "loadBalancer": { "ingress": new } });
            patch(client, raw, INGRESS, o, status).await;
        }
    }
    for (class, cond) in &t.status.classes {
        let Some(o) = raw
            .objects
            .get(&("GatewayClass", String::new(), class.clone()))
        else {
            continue;
        };
        let generation = o.metadata.generation.unwrap_or(0);
        let old = o.status();
        let old = old.get("conditions");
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
        let old = o.status();
        let old_listeners = old["listeners"].as_array();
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
        let mut new = json!({
            "conditions": conditions(&st.conditions, generation, old.get("conditions")),
            "listeners": listeners,
        });
        if !addresses.is_empty() {
            // The API takes 16 of them.
            let all = addresses.iter().take(16).map(Address::of_gateway);
            new["addresses"] = all.collect();
        }
        if gateway_status_same(Some(&old), &new) {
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
        let old = o.status()["parents"]
            .as_array()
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
        let old = o.status()["ancestors"]
            .as_array()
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
    if !new["addresses"].is_null() && old["addresses"] != new["addresses"] {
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

    /// A request to the API server and its answer: a status and a body.
    type Answer = dyn Fn(&str, &str, &str) -> (u16, Value) + Send + Sync;

    fn empty() -> Value {
        json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": []})
    }

    fn refusal(code: u16) -> (u16, Value) {
        let body = json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "message": "no", "reason": "No", "code": code});
        (code, body)
    }

    /// An API server on loopback: empty lists, watches that stay open, 403
    /// for paths that contain `denied`; with `silent` it accepts and never
    /// answers.
    fn api_server(denied: &'static str, silent: bool) -> Client {
        api_server_until(denied, Arc::default(), silent)
    }

    /// `denied` is until `allowed`.
    fn api_server_until(
        denied: &'static str,
        allowed: Arc<std::sync::atomic::AtomicBool>,
        silent: bool,
    ) -> Client {
        let answer = move |_: &str, path: &str, _: &str| {
            let allowed = allowed.load(std::sync::atomic::Ordering::SeqCst);
            if !denied.is_empty() && !allowed && path.contains(denied) {
                refusal(403)
            } else {
                (200, empty())
            }
        };
        api_server_with(Arc::new(answer), silent)
    }

    /// `answer` is given the method, the path and the body.
    #[allow(deprecated)] // the ring provider, as in the gateway's tls.rs
    fn api_server_with(answer: Arc<Answer>, silent: bool) -> Client {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let answer = answer.clone();
                std::thread::spawn(move || {
                    let mut got = Vec::new();
                    let mut b = [0u8; 4096];
                    let (head, body) = loop {
                        let end = got.windows(4).position(|w| w == b"\r\n\r\n");
                        if let Some(end) = end {
                            let head = String::from_utf8_lossy(&got[..end]).into_owned();
                            let len = head
                                .to_ascii_lowercase()
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("content-length:")?.trim().parse().ok()
                                })
                                .unwrap_or(0);
                            if got.len() >= end + 4 + len {
                                break (
                                    head,
                                    String::from_utf8_lossy(&got[end + 4..]).into_owned(),
                                );
                            }
                        }
                        match s.read(&mut b) {
                            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    };
                    let mut words = head.split(' ');
                    let method = words.next().unwrap_or("").to_owned();
                    let path = words.next().unwrap_or("").to_owned();
                    if silent || path.contains("watch=") {
                        // Held open until the client goes.
                        let _ = s.read(&mut b);
                        return;
                    }
                    let (status, body) = answer(&method, &path, &body);
                    let body = body.to_string();
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        // Workspace builds hold more than one provider: name it, as the
        // gateway does. Another test may have been first.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut config = kube::Config::new(url.parse().expect("url"));
        config.default_namespace = "gw".into();
        Client::try_from(config).expect("client")
    }

    /// A cluster with Ingresses and without the Gateway API: `good` can be
    /// served, `bad` asks for a sign-in, and `late` of another namespace,
    /// older than `good`, wants the host that `good` has.
    fn with_ingresses(wrote: Arc<std::sync::Mutex<Vec<(String, Value)>>>) -> Client {
        let list = |items: Value| {
            let mut l = empty();
            l["items"] = items;
            l
        };
        let ingress = |ns: &str, name: &str, host: &str, since: &str, set: Value| {
            json!({ "metadata": { "namespace": ns, "name": name, "uid": name, "resourceVersion": "7",
                    "creationTimestamp": since, "annotations": set },
                "spec": { "ingressClassName": "ployrix", "rules": [{ "host": host, "http": { "paths": [
                    { "path": "/", "pathType": "Prefix", "backend": { "service": { "name": "web", "port": { "number": 80 } } } }] } }] },
                "status": { "loadBalancer": { "ingress": [{ "ip": "198.51.100.1" }] } } })
        };
        let held = about::entries_of(
            "example.test/gateway",
            &[("b", "other", "x.test"), ("a", "good", "a.test")],
        );
        let answer = move |method: &str, path: &str, body: &str| {
            if method != "GET" {
                let body: Value = serde_json::from_str(body).unwrap_or_default();
                let path = path.split('?').next().unwrap_or_default().to_owned();
                wrote
                    .lock()
                    .unwrap()
                    .push((format!("{method} {path}"), body));
                return (200, json!({ "metadata": { "name": "x" } }));
            }
            if path.contains("gateway.networking.k8s.io") {
                return refusal(404);
            }
            let items = if path.contains("/ingressclasses") {
                json!([{ "metadata": { "name": "ployrix" }, "spec": { "controller": "example.test/gateway" } }])
            } else if path.contains("/ingresses") {
                json!([
                    ingress("a", "good", "a.test", "2026-03-01T00:00:00Z", json!({})),
                    ingress(
                        "a",
                        "bad",
                        "b.test",
                        "2026-02-01T00:00:00Z",
                        json!({ "nginx.ingress.kubernetes.io/auth-url": "https://x" })
                    ),
                    ingress("b", "late", "a.test", "2026-01-01T00:00:00Z", json!({}))
                ])
            } else if path.contains("/services") {
                json!([
                    { "metadata": { "namespace": "a", "name": "web" }, "spec": { "ports": [{ "port": 80 }] } },
                    { "metadata": { "namespace": "gw", "name": "lb" }, "spec": { "type": "LoadBalancer" },
                      "status": { "loadBalancer": { "ingress": [{ "ip": "203.0.113.7" }] } } }
                ])
            } else if path.contains("/endpointslices") {
                let slice = |ns: &str, of: &str, ip: &str| {
                    json!({ "metadata": { "namespace": ns, "name": of, "labels": { "kubernetes.io/service-name": of } },
                        "addressType": "IPv4", "ports": [{ "port": 8080 }],
                        "endpoints": [{ "addresses": [ip], "conditions": { "ready": true } }] })
                };
                json!([slice("a", "web", "10.0.0.1"), slice("gw", "lb", "10.0.0.9")])
            } else if path.contains("/configmaps") {
                json!([{ "metadata": { "namespace": "gw", "name": about::CONFIG_MAP, "resourceVersion": "9" },
                    "binaryData": held }])
            } else {
                json!([])
            };
            (200, list(items))
        };
        api_server_with(Arc::new(answer), false)
    }

    #[tokio::test]
    async fn ingresses_are_served_and_reported_without_the_gateway_api() {
        let wrote = Arc::<std::sync::Mutex<Vec<(String, Value)>>>::default();
        let client = with_ingresses(wrote.clone());
        let mut s = settings(Duration::from_secs(5));
        s.write_status = true;
        s.options.own_ips = ["10.0.0.9".parse().expect("address")].into();
        s.state_dir = s.state_dir.join("ingress");
        let _ = std::fs::create_dir_all(&s.state_dir);
        let gw = Strict::default();
        let ran = tokio::time::timeout(
            Duration::from_secs(3),
            follow(&client, &s, &gw, &mut Held::default()),
        )
        .await;
        assert!(ran.is_err(), "still running: {ran:?}");
        let _ = std::fs::remove_dir_all(&s.state_dir);
        let live = gw.live.lock().unwrap().clone().expect("live");
        let routes: Vec<_> = live.routes.iter().map(|r| (&r.tenant, &r.hosts)).collect();
        assert!(
            routes.iter().any(|(_, h)| h.contains(&"a.test".to_owned())),
            "{routes:?}"
        );
        let wrote = wrote.lock().unwrap().clone();
        let to = |at: &str| -> Vec<&Value> {
            (wrote.iter().filter(|(p, _)| p.contains(at)).map(|(_, b)| b)).collect()
        };
        let addresses = |name: &str| {
            let all = to(&format!("/namespaces/a/ingresses/{name}/status"));
            all.first()
                .map(|b| b["status"]["loadBalancer"]["ingress"].clone())
        };
        assert_eq!(addresses("good"), Some(json!([{ "ip": "203.0.113.7" }])));
        assert_eq!(addresses("bad"), Some(json!([])));
        let maps = to("/namespaces/gw/configmaps/ployrix-gateway-ingress");
        assert_eq!(maps[0]["metadata"]["resourceVersion"], "9");
        let entries = &maps[0]["binaryData"];
        // (What is there already stays as it is and is not sent.)
        assert_eq!(entries["example.test-gateway.b.gz"], Value::Null, "gone");
        assert_eq!(entries.as_object().map(serde_json::Map::len), Some(1));
        let events = to("/events/");
        let said = |of: &str| {
            events
                .iter()
                .find(|e| e["involvedObject"]["uid"] == of)
                .map(|e| e["message"].to_string())
        };
        assert!(said("bad").expect("an Event").contains("auth-url"));
        assert!(
            said("late")
                .expect("an Event")
                .contains("another namespace")
        );
        assert_eq!(said("good"), None);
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
        let mut held = Held::default();
        let runs = follow(&client, &s, &applied, &mut held);
        tokio::pin!(runs);
        let early = tokio::time::timeout(Duration::from_secs(2), &mut runs).await;
        assert!(early.is_err(), "nothing has changed: {early:?}");
        allowed.store(true, std::sync::atomic::Ordering::SeqCst);
        let ended = tokio::time::timeout(Duration::from_secs(10), runs).await;
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
        // With everything there is nothing to look for.
        let ran = tokio::time::timeout(
            Duration::from_secs(2),
            follow(&client, &s, &applied, &mut Held::default()),
        )
        .await;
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
                memory: 16 << 30,
            },
            state_dir: std::env::temp_dir().join(format!("pgw-k8s-start-{}", std::process::id())),
            write_status: false,
            addresses: Vec::new(),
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
            run(
                client,
                settings(limit),
                applied.clone(),
                &mut Held::default(),
            ),
        )
        .await
        .expect("gives up at its limit");
        assert_eq!(applied.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        ended.expect_err("nothing was listed").to_string()
    }

    #[tokio::test]
    async fn an_api_server_that_never_answers_ends_the_start() {
        let e = start_error(api_server("", true)).await;
        assert!(e.contains("still missing: IngressClass ("), "{e}");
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
            run(
                api_server("", false),
                s,
                applied.clone(),
                &mut Held::default(),
            ),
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
                run(
                    api_server(denied, false),
                    s,
                    applied.clone(),
                    &mut Held::default(),
                ),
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

    /// What nobody reads here counts what it takes, and a status, which says
    /// what fits, never changes what does.
    #[test]
    fn objects_count_what_they_take() {
        use kube::runtime::watcher::Event as Seen;
        let kinds = [
            INGRESS,
            INGRESS_CLASS,
            "GatewayClass",
            "Gateway",
            "HTTPRoute",
        ];
        let mut stores: BTreeMap<_, _> = (KINDS.iter())
            .filter(|k| kinds.contains(&k.1))
            .map(|(group, kind, version, _)| {
                let ar = resource(group, kind, version);
                (*kind, (ar.clone(), Writer::<Read>::new(ar)))
            })
            .collect();
        let note = std::cell::Cell::new(0);
        let mut put = |kind: &str, ns: &str, name: &str, spec: Value, status: usize| {
            let notes = json!({ "note": "x".repeat(note.get()) });
            let o = json!({ "metadata": { "namespace": ns, "name": name, "annotations": notes },
                            "spec": spec, "status": { "said": "x".repeat(status) } });
            let o: Read = serde_json::from_str(&o.to_string()).unwrap();
            stores
                .get_mut(kind)
                .unwrap()
                .1
                .apply_watcher_event(&Seen::Apply(o));
            let dynamic = stores
                .iter()
                .map(|(k, (ar, w))| (*k, (ar.clone(), w.as_reader())));
            let w = Watched {
                dynamic: dynamic.collect(),
                services: Writer::new(()).as_reader(),
                slices: Writer::new(()).as_reader(),
                secrets: Writer::new(()).as_reader(),
                namespaces: Writer::new(()).as_reader(),
                config_maps: None,
                held: None,
                backend_tls_unread: false,
            };
            snapshot(&w, &Linger::seen(&w), "ours")
        };
        put(INGRESS_CLASS, "", "a", json!({ "controller": "ours" }), 0);
        put(INGRESS_CLASS, "", "b", json!({ "controller": "theirs" }), 0);
        put(
            "GatewayClass",
            "",
            "a",
            json!({ "controllerName": "ours" }),
            0,
        );
        put(
            "GatewayClass",
            "",
            "b",
            json!({ "controllerName": "theirs" }),
            0,
        );
        let gateway = |class: &str| json!({ "gatewayClassName": class, "listeners": [] });
        put("Gateway", "x", "a", gateway("a"), 0);
        let mut last = put("Gateway", "x", "b", gateway("b"), 0).0.size;
        let hosts: Vec<Value> = (0..1_000)
            .map(|i| json!({ "host": format!("h{i}.test") }))
            .collect();
        let names: Vec<String> = (0..1_000).map(|i| format!("h{i}.test")).collect();
        let ingress = |class: &str| json!({ "ingressClassName": class, "rules": hosts });
        let route = |to: &str| json!({ "parentRefs": [{ "name": to }], "hostnames": names });
        for (kind, of) in [
            (INGRESS, &ingress as &dyn Fn(&str) -> Value),
            ("HTTPRoute", &route),
        ] {
            for (class, factor) in [("b", 1), ("a", 6)] {
                let spec = of(class);
                let text = spec.to_string().len();
                let (c, raw) = put(kind, "x", class, spec.clone(), 0);
                let took = c.size - last;
                assert!(
                    (factor * text..factor * text + 6_000).contains(&took),
                    "{took}"
                );
                let ours = c.ingresses.len() + c.http_routes.len();
                assert_eq!(
                    ours,
                    usize::from(kind != INGRESS) + usize::from(class == "a")
                );
                // The status of both may have to be written.
                assert!(raw.get(kind, &("x".into(), class.into())).is_some());
                let more = put(kind, "x", class, spec, 5_000).0.size - c.size;
                assert_eq!(more, if class == "a" { 0 } else { 5_000 });
                last = put(kind, "x", class, of(class), 0).0.size;
                // The cluster has the annotations of our Ingresses once more.
                note.set(5_000);
                let more = put(kind, "x", class, of(class), 0).0.size - last;
                let twice = kind == INGRESS && class == "a";
                assert_eq!(more, if twice { 10_000 } else { 5_000 });
                note.set(0);
                last = put(kind, "x", class, of(class), 0).0.size;
            }
        }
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
            let mut left_out = checked.left_out(&c, "me", &gw);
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
                .left_out(&c, "me", &gw)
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
            let o: Read = serde_json::from_value(json!({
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
        let route = |name: &str| ("HTTPRoute", "a".to_owned(), name.to_owned());
        let list = |hosts: &[&str]| -> Vec<String> { hosts.iter().map(|h| (*h).into()).collect() };
        let hosts = list(&["a.test", "b.test", "c.test"]);
        assert_eq!(got.routes, BTreeMap::from([(route("r"), hosts.clone())]));

        // What the last round gave and no status says is there once more.
        let mut got = got;
        let last = Lists::from([
            (route("r"), list(&["a.test, new.test, *:80/01"])),
            (
                route("gone"),
                list(&["g.test, h.test:80", "c.test:443, j.test"]),
            ),
            (
                ("HTTPRoute", "b".to_owned(), "gone".to_owned()),
                list(&["a.test:443"]),
            ),
        ]);
        let of_ingress = (("a".to_owned(), "gone".to_owned()), list(&["j.test"]));
        with_known(&mut got, [of_ingress], &last);
        let ingress = (INGRESS, "a".to_owned(), "gone".to_owned());
        let of_r = ["*:80/01", "a.test", "b.test", "c.test", "new.test"];
        let all = [
            (route("r"), list(&of_r)),
            (
                route("gone"),
                list(&["c.test:443", "g.test", "h.test:80", "j.test"]),
            ),
            (ingress, list(&["j.test"])),
        ];
        got.routes.values_mut().for_each(|h| h.sort_unstable());
        assert_eq!(got.routes, BTreeMap::from(all));

        // A port is what both know: the status may be an old one.
        let last = Lists::from([(route("r"), list(&["a.test:80+443, b.test:443, c.test:-"]))]);
        let said = ["a.test:80+8080", "b.test:80+443", "c.test"];
        let mut got = Serving::default();
        got.routes.insert(route("r"), list(&said));
        with_known(&mut got, [], &last);
        let both = ["a.test", "b.test:443", "c.test:-"];
        assert_eq!(got.routes[&route("r")], list(&both));
    }

    /// Gateways and classes that are made anew are there all the time, and
    /// what hangs on them; for good they go ten seconds after.
    #[test]
    fn a_gateway_that_is_made_anew_is_not_missed() {
        use kube::runtime::watcher::Event as Seen;
        let mut stores: BTreeMap<_, _> = (KINDS.iter())
            .map(|(group, kind, version, _)| {
                let ar = resource(group, kind, version);
                (*kind, (ar.clone(), Writer::<Read>::new(ar)))
            })
            .collect();
        let object = |kind: &str, day: &str| -> Read {
            let (ns, spec) = match kind {
                "GatewayClass" => ("", json!({ "controllerName": "me" })),
                "Gateway" => ("a", json!({ "gatewayClassName": "x", "listeners": [] })),
                INGRESS_CLASS => ("", json!({ "controller": "me" })),
                "HTTPRoute" => ("a", json!({ "parentRefs": [{ "name": "x" }] })),
                _ => ("a", json!({ "ingressClassName": "x" })),
            };
            let meta = json!({ "namespace": ns, "name": "x", "creationTimestamp": day });
            serde_json::from_str(&json!({ "metadata": meta, "spec": spec }).to_string())
                .expect("object")
        };
        let watched = |stores: &BTreeMap<&'static str, (ApiResource, Writer<Read>)>| Watched {
            dynamic: (stores.iter())
                .map(|(k, (ar, w))| (*k, (ar.clone(), w.as_reader())))
                .collect(),
            services: Writer::new(()).as_reader(),
            slices: Writer::new(()).as_reader(),
            secrets: Writer::new(()).as_reader(),
            namespaces: Writer::new(()).as_reader(),
            config_maps: None,
            held: None,
            backend_tls_unread: false,
        };
        let (old, new) = ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z");
        for kind in ["HTTPRoute", INGRESS].into_iter().chain(LINGERS) {
            let put = &mut stores.get_mut(kind).expect("kind").1;
            put.apply_watcher_event(&Seen::Apply(object(kind, old)));
        }
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut linger = Linger::default();
        let mut there = |stores: &_, now: Instant| {
            let w = watched(stores);
            linger.look(&w, now);
            let (c, raw) = snapshot(&w, &linger, "me");
            let counts = (c.gateways.len(), c.http_routes.len(), c.ingresses.len());
            let created = c.gateways.first().map(|g| g.meta.created.clone());
            // None of those that are gone has a status to write.
            let named = LINGERS.map(|k| raw.objects.keys().filter(|o| o.0 == k).count());
            (counts, created, named, linger.until(), c.size)
        };
        let all = there(&stores, at(0));
        assert_eq!((all.0, all.2, all.3), ((1, 1, 1), [1, 1, 1], None));
        for (kind, without) in [
            ("GatewayClass", (0, 0, 1)),
            ("Gateway", (0, 0, 1)),
            (INGRESS_CLASS, (1, 1, 0)),
        ] {
            let change = |stores: &mut BTreeMap<_, (ApiResource, Writer<Read>)>, e| {
                stores
                    .get_mut(kind)
                    .expect("kind")
                    .1
                    .apply_watcher_event(&e);
            };
            for (from, back) in [(100, Some(109)), (200, None)] {
                change(&mut stores, Seen::Delete(object(kind, old)));
                for s in [0, 5] {
                    let now = there(&stores, at(from + s));
                    assert_eq!((now.0, now.4), (all.0, all.4), "{kind}");
                    assert_eq!(now.3, Some(at(from + 10)), "{kind}");
                    assert_eq!(now.2.iter().sum::<usize>(), 2, "{kind}");
                }
                if let Some(back) = back {
                    change(&mut stores, Seen::Apply(object(kind, new)));
                    let now = there(&stores, at(back));
                    assert_eq!((now.0, now.2, now.3), (all.0, all.2, None), "{kind}");
                    let of = if kind == "Gateway" { new } else { old };
                    assert_eq!(now.1.as_deref(), Some(of));
                } else {
                    let now = there(&stores, at(from + 10));
                    assert_eq!((now.0, now.3), (without, None), "{kind}");
                }
                change(&mut stores, Seen::Apply(object(kind, old)));
                there(&stores, at(from + 20));
            }
        }
    }

    /// The stores go on while a round reads them.
    #[test]
    fn a_round_sees_gateways_once() {
        use kube::runtime::watcher::Event as Seen;
        let ar = resource("gateway.networking.k8s.io", "Gateway", "v1");
        let class = resource("gateway.networking.k8s.io", "GatewayClass", "v1");
        let mut gateways = Writer::<Read>::new(ar.clone());
        let mut classes = Writer::<Read>::new(class.clone());
        let object = |ns: &str, day: &str, spec: Value| -> Read {
            let meta = json!({ "namespace": ns, "name": "x", "creationTimestamp": day });
            serde_json::from_str(&json!({ "metadata": meta, "spec": spec }).to_string())
                .expect("object")
        };
        let gateway = |day: &str| {
            object(
                "a",
                day,
                json!({ "gatewayClassName": "x", "listeners": [] }),
            )
        };
        let (old, new) = ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z");
        classes.apply_watcher_event(&Seen::Apply(object(
            "",
            old,
            json!({ "controllerName": "me" }),
        )));
        gateways.apply_watcher_event(&Seen::Apply(gateway(old)));
        let w = Watched {
            dynamic: BTreeMap::from([
                ("Gateway", (ar, gateways.as_reader())),
                ("GatewayClass", (class, classes.as_reader())),
            ]),
            services: Writer::new(()).as_reader(),
            slices: Writer::new(()).as_reader(),
            secrets: Writer::new(()).as_reader(),
            namespaces: Writer::new(()).as_reader(),
            config_maps: None,
            held: None,
            backend_tls_unread: false,
        };
        let there = |linger: &Linger| {
            let (c, _) = snapshot(&w, linger, "me");
            let all = c.gateways.iter().map(|g| g.meta.created.clone());
            all.collect::<Vec<_>>()
        };
        let mut linger = Linger::seen(&w);
        gateways.apply_watcher_event(&Seen::Delete(gateway(old)));
        assert_eq!(there(&linger), [old]);
        linger.look(&w, Instant::now());
        gateways.apply_watcher_event(&Seen::Apply(gateway(new)));
        assert_eq!(there(&linger), [old]);
        linger.look(&w, Instant::now());
        assert_eq!(there(&linger), [new]);
    }

    /// Not without end where somebody makes and deletes them in turn.
    #[test]
    fn so_many_are_missed() {
        use kube::runtime::watcher::Event as Seen;
        let ar = resource("gateway.networking.k8s.io", "Gateway", "v1");
        let mut w = Writer::<Read>::new(ar.clone());
        let mut linger = Linger::default();
        let start = Instant::now();
        let look = |w: &Writer<Read>, linger: &mut Linger, at: u64| {
            let watched = Watched {
                dynamic: BTreeMap::from([("Gateway", (ar.clone(), w.as_reader()))]),
                services: Writer::new(()).as_reader(),
                slices: Writer::new(()).as_reader(),
                secrets: Writer::new(()).as_reader(),
                namespaces: Writer::new(()).as_reader(),
                config_maps: None,
                held: None,
                backend_tls_unread: false,
            };
            linger.look(&watched, start + Duration::from_secs(at));
            linger.gone.len()
        };
        let gateway = |ns: &str, i: usize| -> Read {
            let meta = json!({ "namespace": ns, "name": format!("g{i}") });
            serde_json::from_str(&json!({ "metadata": meta, "spec": {} }).to_string())
                .expect("object")
        };
        for ns in ["a", "b"] {
            for i in 0..40 {
                w.apply_watcher_event(&Seen::Apply(gateway(ns, i)));
            }
        }
        assert_eq!(look(&w, &mut linger, 0), 0);
        for i in 0..40 {
            w.apply_watcher_event(&Seen::Delete(gateway("a", i)));
        }
        assert_eq!(look(&w, &mut linger, 1), MAX_GONE);
        w.apply_watcher_event(&Seen::Delete(gateway("b", 0)));
        assert_eq!(look(&w, &mut linger, 5), MAX_GONE + 1);
        assert_eq!(look(&w, &mut linger, 11), 1);
        assert_eq!(look(&w, &mut linger, 15), 0);
    }

    /// The listeners of a Gateway that is made anew have what they had.
    #[test]
    fn what_listeners_have_is_remembered() {
        let mut c = crate::tests::cluster();
        let t = translate::translate(&c, &crate::tests::options());
        crate::tests::remember(&mut c, &t);
        assert!(!c.serving.listeners.is_empty());
        let given = served_listeners(&t.status.gateways, crate::tests::CONTROLLER);
        assert_eq!(given, c.serving.listeners);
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
