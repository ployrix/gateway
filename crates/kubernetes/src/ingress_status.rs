//! What the controller says about Ingresses, whose own status only has
//! room for the addresses they are reached at: which of them has which host
//! names, in a ConfigMap beside the gateway, and what is wrong with one, as
//! an Event `kubectl describe ingress` shows.

use crate::translate::{self, IngressStatus, Key, Owners, digest, host_in};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{ConfigMap, Event, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::{Patch, PatchParams};
use kube::{Api, Client};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The ConfigMap in the gateway's namespace, as the manifest creates it.
pub(crate) const CONFIG_MAP: &str = "ployrix-gateway-ingress";
/// How much of it is used: the API takes 1 MiB.
const MAX_HELD_BYTES: usize = 900 * 1024;
/// The part one namespace may fill.
const NAMESPACE_HELD_BYTES: usize = MAX_HELD_BYTES / 4;
/// The text of one namespace is not read any further, and no longer one is
/// written: names that are alike take a hundredth of it compressed.
const MAX_HELD_TEXT: usize = 32 << 20;
/// In the place of an Ingress's name: the namespace has more of them than
/// there was room for.
const NOT_ALL: &str = "";
/// Every write is a round for the other replicas. Should two of them ever
/// disagree for good, they write no more often than this, after the first
/// [`WRITES_AT_ONCE`].
pub(crate) const WRITE_EVERY: Duration = Duration::from_secs(10);
const WRITES_AT_ONCE: u32 = 12;
/// Who writes, for the API server.
const WRITER: &str = "ployrix-gateway";
/// Events are forgotten after an hour; what still holds is said again.
pub(crate) const SAY_AGAIN: Duration = Duration::from_secs(30 * 60);
/// The API takes messages of up to 1,024 bytes.
const MAX_MESSAGE: usize = 1_000;

/// Which Ingress has which host names and places. An older one that is
/// changed to ask for a name does not take it from the one that has it, not
/// after a restart either.
#[derive(Debug, Default)]
pub struct Held {
    /// What the ConfigMap says, and what this process knows beside it: there
    /// may not be room for all. Each list is in order.
    known: Hosts,
    /// This process has seen itself what they have.
    sure: bool,
    /// For what, and beside what in the ConfigMap, there was no more to
    /// write.
    settled: Option<(u64, u64)>,
    hasher: RandomState,
    /// That it cannot be kept is said once.
    said: bool,
    /// Until when the writes so far would have taken with [`WRITE_EVERY`]
    /// between them.
    paid: Option<Instant>,
    /// There is something to write that has to wait.
    waits: bool,
}

type Hosts = BTreeMap<Key, Vec<String>>;
/// What a namespace's Ingresses have, by name.
type Part<'a> = BTreeMap<&'a str, &'a [String]>;
/// What the ConfigMap has, by namespace, as it is there.
type Entries<'a> = BTreeMap<&'a str, &'a [u8]>;

/// The ConfigMap has an entry for each namespace, compressed: many names of
/// one owner are alike.
fn data_key(controller: &str, ns: &str) -> String {
    format!("{}.{ns}.gz", translate::ident(&[controller]))
}

/// Nothing if it would be too long to be read again.
fn packed(part: &Part) -> Option<Vec<u8>> {
    let mut out = GzEncoder::new(Vec::new(), Compression::default());
    let text = serde_json::to_vec(part).unwrap_or_default();
    if text.len() > MAX_HELD_TEXT {
        return None;
    }
    // (Into memory: there is nothing to fail.)
    out.write_all(&text).and_then(|()| out.finish()).ok()
}

fn unpacked(packed: &[u8]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut text = Vec::new();
    (GzDecoder::new(packed)
        .take(MAX_HELD_TEXT as u64)
        .read_to_end(&mut text))
    .map_err(|e| e.to_string())?;
    serde_json::from_slice(&text).map_err(|e| e.to_string())
}

/// The entries of `controller` in `map`, by namespace.
fn entries_in<'a>(
    map: Option<&'a ConfigMap>,
    controller: &str,
) -> impl Iterator<Item = (&'a str, &'a [u8])> {
    let all = map.and_then(|m| m.binary_data.as_ref()).into_iter();
    all.flatten().filter_map(move |(key, packed)| {
        // (No namespace has a dot in its name.)
        let (_, ns) = key.strip_suffix(".gz")?.rsplit_once('.')?;
        (data_key(controller, ns) == *key).then_some((ns, &packed.0[..]))
    })
}

impl Held {
    /// What `map` says, and what this process knows beside it. It is to be
    /// given back with [`Held::keep`] or [`Held::again`]: there can be many,
    /// so nobody has a copy.
    ///
    /// Also the namespaces with more than that, as long as this process has
    /// not seen what they have.
    pub(crate) fn read(
        &mut self,
        map: Option<&ConfigMap>,
        controller: &str,
    ) -> (Hosts, BTreeSet<String>) {
        let mut known = std::mem::take(&mut self.known);
        let mut more = BTreeSet::new();
        if self.has_read(map, controller) {
            return (known, more);
        }
        let mut written = Hosts::new();
        for (ns, packed) in entries_in(map, controller) {
            let mut all = unpacked(packed).unwrap_or_else(|error| {
                tracing::warn!(config_map = CONFIG_MAP, namespace = ns, %error, "not understood; writing it anew");
                [(NOT_ALL.to_owned(), Vec::new())].into()
            });
            if all.remove(NOT_ALL).is_some() && !self.sure {
                more.insert(ns.to_owned());
            }
            let all = all.into_iter();
            written.extend(all.map(|(name, h)| ((ns.to_owned(), name), h)));
        }
        // Two processes may know different things, so what is written down
        // counts where they do not agree.
        if !known.is_empty() {
            let mut owners = Owners::default();
            for ((ns, _), hosts) in &written {
                let ns: Rc<str> = ns.as_str().into();
                let names = hosts.iter().map(|h| host_in(h).to_owned());
                names.for_each(|h| owners.insert(h, &ns));
            }
            for ((ns, _), hosts) in &mut known {
                hosts.retain(|h| owners.against(host_in(h), ns).is_none());
            }
        }
        known.retain(|_, hosts| !hosts.is_empty());
        for (key, hosts) in written {
            let known = known.entry(key).or_default();
            if *known != hosts {
                translate::both_know(known, hosts);
            }
        }
        (known, more)
    }

    /// Whether `map` says what this process wrote there, or found that it
    /// needs no change.
    pub(crate) fn has_read(&self, map: Option<&ConfigMap>, controller: &str) -> bool {
        let there: Entries = entries_in(map, controller).collect();
        let hash = self.hasher.hash_one(there);
        self.settled.is_some_and(|(_, settled)| settled == hash)
    }

    /// Takes back what [`Held::read`] gave, where nothing came of it.
    pub(crate) fn again(&mut self, known: impl Iterator<Item = (Key, Vec<String>)>) {
        self.known = known.collect();
    }

    /// Remembers what the Ingresses have `now`, and takes it from there.
    pub(crate) fn keep(&mut self, now: &mut BTreeMap<Key, IngressStatus>) {
        let some = now.iter_mut().filter(|(_, st)| !st.has.is_empty());
        self.known = some
            .map(|(k, st)| {
                let mut has = std::mem::take(&mut st.has);
                has.sort_unstable();
                has.dedup();
                (k.clone(), has)
            })
            .collect();
        self.sure = true;
    }

    /// Whether [`Held::write`] is to be called again after [`WRITE_EVERY`].
    pub(crate) fn waits(&self) -> bool {
        self.waits
    }

    fn may_write(&mut self, now: Instant) -> bool {
        let paid = self.paid.map_or(now, |paid| paid.max(now));
        let may = paid.duration_since(now) <= WRITE_EVERY * (WRITES_AT_ONCE - 1);
        if may {
            self.paid = Some(paid + WRITE_EVERY);
        }
        may
    }

    /// Writes down what is known. `oldest` lists the Ingresses by age, and
    /// `refused` the hosts namespaces ask for in vain.
    pub(crate) async fn write(
        &mut self,
        client: &Client,
        map: Option<&ConfigMap>,
        controller: &str,
        oldest: &[Key],
        refused: &BTreeMap<String, String>,
    ) {
        self.waits = false;
        let Some(map) = map else {
            self.settled = None;
            if !self.known.is_empty() && !std::mem::replace(&mut self.said, true) {
                tracing::warn!(
                    config_map = CONFIG_MAP,
                    "not there or not readable: after a restart the older of two Ingresses for one host gets it, not the one that had it; apply the current manifest"
                );
            }
            return;
        };
        let there = entries_in(Some(map), controller).collect();
        let entries = self.entries(&there, oldest, refused);
        if entries.is_empty() {
            return;
        }
        if !self.may_write(Instant::now()) {
            self.waits = true;
            return;
        }
        let ns = map.metadata.namespace.as_deref().unwrap_or_default();
        let api: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
        let entries: BTreeMap<String, Option<ByteString>> = (entries.into_iter())
            .map(|(ns, packed)| (data_key(controller, &ns), packed.map(ByteString)))
            .collect();
        let body = json!({
            "metadata": { "resourceVersion": map.metadata.resource_version },
            "binaryData": entries,
        });
        let writer = PatchParams {
            field_manager: Some(WRITER.into()),
            ..PatchParams::default()
        };
        match api.patch(CONFIG_MAP, &writer, &Patch::Merge(&body)).await {
            Ok(new) => {
                self.said = false;
                let there: Entries = entries_in(Some(&new), controller).collect();
                let known = self.hasher.hash_one((&self.known, refused));
                self.settled = Some((known, self.hasher.hash_one(there)));
            }
            // Another replica was first; the next round has what it wrote.
            Err(kube::Error::Api(e)) if e.code == 409 => {}
            Err(e) if !std::mem::replace(&mut self.said, true) => {
                tracing::warn!(config_map = CONFIG_MAP, error = %e, "cannot write which Ingress has which host names; apply the current manifest");
            }
            Err(_) => {}
        }
    }

    /// The entries of the ConfigMap that are to be changed, by namespace:
    /// `None` for one that is to go.
    fn entries(
        &mut self,
        there: &Entries,
        oldest: &[Key],
        refused: &BTreeMap<String, String>,
    ) -> BTreeMap<String, Option<Vec<u8>>> {
        let both = (
            self.hasher.hash_one((&self.known, refused)),
            self.hasher.hash_one(there),
        );
        if self.settled == Some(both) {
            return BTreeMap::new();
        }
        let out = self.changed(there, oldest, refused);
        self.settled = out.is_empty().then_some(both);
        out
    }

    /// There may not be room for all that is known: for each namespace what
    /// somebody else asks for comes first, as only that can be lost, then
    /// what is written down already, then the oldest.
    ///
    /// Two replicas do not undo what the other did, also when they do not
    /// compress alike: an entry that says what this one knows stays, however
    /// long it is, and only grows when more has room.
    fn changed(
        &self,
        there: &Entries,
        oldest: &[Key],
        refused: &BTreeMap<String, String>,
    ) -> BTreeMap<String, Option<Vec<u8>>> {
        type Of<'a> = (&'a str, &'a [String]);
        let mut all: BTreeMap<&str, Vec<Of>> = BTreeMap::new();
        for key in oldest {
            if let Some(hosts) = self.known.get(key) {
                all.entry(&key.0).or_default().push((&key.1, hosts));
            }
        }
        let gone = there.keys().filter(|ns| !all.contains_key(*ns));
        let mut out: BTreeMap<String, Option<Vec<u8>>> =
            gone.map(|ns| ((*ns).to_owned(), None)).collect();
        // Each keeps the room it takes now, so nobody loses what is written
        // down to somebody who grows.
        let takes = |ns: &str| there.get(ns).map_or(0, |packed| packed.len());
        let taken = all.keys().map(|ns| takes(ns)).sum();
        let mut left = MAX_HELD_BYTES.saturating_sub(taken);
        let mut wanted: Option<Owners> = None;
        let mut missing = 0;
        for (ns, mut order) in all {
            // (One after the other: unpacked they take much more room.)
            let written = there.get(ns).and_then(|packed| unpacked(packed).ok());
            let mut written = written.unwrap_or_default();
            let was_short = written.remove(NOT_ALL).is_some();
            let same = |order: &[Of]| {
                let there = |(name, hosts): &Of| written.get(*name).is_some_and(|w| w == hosts);
                order.len() == written.len() && order.iter().all(there)
            };
            if !was_short && same(&order) {
                continue;
            }
            // No more than half of what the others leave, so there is always
            // room for those who come later and have little.
            let most = takes(ns).max((left + takes(ns)) / 2);
            let most = NAMESPACE_HELD_BYTES.min(most);
            let pack = |order: &[Of], n: usize, most: usize| {
                let short = (n < order.len()).then_some((NOT_ALL, &[][..]));
                let part = order[..n].iter().copied().chain(short).collect();
                packed(&part).filter(|new| new.len() <= most)
            };
            let mut new = pack(&order, order.len(), most);
            if new.is_none() {
                let wanted = wanted.get_or_insert_with(|| {
                    let mut wanted = Owners::default();
                    for (host, ns) in refused {
                        wanted.insert(host.clone(), &ns.as_str().into());
                    }
                    wanted
                });
                order.sort_by_cached_key(|(name, hosts)| {
                    let mut names = hosts.iter().map(|h| host_in(h));
                    let wanted = names.any(|h| wanted.against(h, ns).is_some());
                    (!wanted, !written.contains_key(*name))
                });
                // The largest number of them that has room.
                let stays = order.get(..written.len()).is_some_and(same);
                let mut fits = if stays { written.len() } else { 0 };
                let mut over = order.len();
                while over - fits > 1 {
                    let n = fits.midpoint(over);
                    match pack(&order, n, most) {
                        Some(some) => (fits, new) = (n, Some(some)),
                        None => over = n,
                    }
                }
                missing += order.len() - fits;
                if new.is_none() && stays && was_short {
                    continue;
                }
                let some = |n| pack(&order, n, usize::MAX);
                new = new.or_else(|| some(fits)).or_else(|| some(0));
            }
            let size = new.as_ref().map_or(0, Vec::len);
            left = (left + takes(ns)).saturating_sub(size);
            out.insert(ns.to_owned(), new);
        }
        if missing > 0 {
            tracing::warn!(
                config_map = CONFIG_MAP,
                ingresses = missing,
                "no room to write down the host names of all Ingresses; those that another namespace asks for come first"
            );
        }
        out
    }
}

/// Where visitors reach the gateway.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Address {
    Ip(IpAddr),
    Host(String),
}

impl std::str::FromStr for Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Ok(ip) = s.parse() {
            return Ok(Self::Ip(ip));
        }
        let label = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if s.len() <= 253 && s.split('.').all(label) {
            return Ok(Self::Host(s.to_ascii_lowercase()));
        }
        Err(format!("{s:?} is neither an IP address nor a host name"))
    }
}

impl Address {
    /// As in `status.loadBalancer.ingress`.
    pub(crate) fn of_ingress(&self) -> Value {
        match self {
            Self::Ip(ip) => json!({ "ip": ip }),
            Self::Host(h) => json!({ "hostname": h }),
        }
    }

    /// As in a Gateway's `status.addresses`.
    pub(crate) fn of_gateway(&self) -> Value {
        match self {
            Self::Ip(ip) => json!({ "type": "IPAddress", "value": ip }),
            Self::Host(h) => json!({ "type": "Hostname", "value": h }),
        }
    }
}

/// The addresses of the LoadBalancer Services in the gateway's namespace
/// `ns` that lead to it. A pod that is not ready yet is theirs as well.
pub(crate) fn addresses(
    services: &[Arc<Service>],
    slices: &[Arc<EndpointSlice>],
    ns: &str,
    own_ips: &[IpAddr],
) -> Vec<Address> {
    let here = |of: &Option<String>| of.as_deref() == Some(ns);
    let mut to_us: BTreeSet<&str> = BTreeSet::new();
    for e in slices.iter().filter(|e| here(&e.metadata.namespace)) {
        let addresses = e.endpoints.iter().flat_map(|p| &p.addresses);
        let ours = addresses
            .filter_map(|a| a.parse::<IpAddr>().ok())
            .any(|a| own_ips.contains(&a));
        let labels = e.metadata.labels.as_ref();
        let service = labels.and_then(|l| l.get("kubernetes.io/service-name"));
        to_us.extend(service.filter(|_| ours).map(String::as_str));
    }
    let mut out = BTreeSet::new();
    for s in services.iter().filter(|s| here(&s.metadata.namespace)) {
        let kind = s.spec.as_ref().and_then(|s| s.type_.as_deref());
        let name = s.metadata.name.as_deref().unwrap_or_default();
        if kind != Some("LoadBalancer") || !to_us.contains(name) {
            continue;
        }
        let balancer = s.status.as_ref().and_then(|s| s.load_balancer.as_ref());
        for i in balancer
            .into_iter()
            .flat_map(|b| b.ingress.iter().flatten())
        {
            let ip = i.ip.as_deref().and_then(|ip| ip.parse().ok());
            out.extend(ip.map(Address::Ip));
            let host = i.hostname.as_deref().filter(|h| !h.is_empty());
            out.extend(host.and_then(|h| h.parse().ok()));
        }
    }
    out.into_iter().collect()
}

/// What has been said about the problems of Ingresses.
#[derive(Default)]
pub(crate) struct Told {
    /// By Ingress: the words, since when they hold and when they were last
    /// said.
    said: BTreeMap<Key, (String, String, Instant)>,
    /// Namespaces no Event could be written to (one that is ending takes
    /// none), which are left alone until this time.
    refused: Arc<Mutex<BTreeMap<String, Instant>>>,
}

impl Told {
    pub(crate) fn any(&self) -> bool {
        !self.said.is_empty()
    }

    /// The Events that are due. `uid` gives that of an Ingress.
    pub(crate) fn due(
        &mut self,
        now: &BTreeMap<Key, IngressStatus>,
        controller: &str,
        time: &str,
        uid: impl Fn(&Key) -> Option<String>,
    ) -> Vec<Value> {
        self.said
            .retain(|k, _| now.get(k).is_some_and(|st| !st.problems.is_empty()));
        let mut out = Vec::new();
        for (key, st) in now.iter().filter(|(_, st)| !st.problems.is_empty()) {
            let words = cut(&st.problems.join("; "));
            let entry = self.said.get(key).filter(|(old, ..)| *old == words);
            let since = entry.map_or(time, |(_, since, _)| since).to_owned();
            if entry.is_some_and(|(.., last)| last.elapsed() < SAY_AGAIN) {
                continue;
            }
            if entry.is_none() {
                tracing::warn!(namespace = %key.0, ingress = %key.1, served = st.served, problems = %words, "Ingress is not served as it asks");
            }
            out.push(event(
                key,
                st.served,
                &words,
                controller,
                &since,
                time,
                uid(key),
            ));
            self.said
                .insert(key.clone(), (words, since, Instant::now()));
        }
        out
    }

    /// Writes `events`, one after the other.
    pub(crate) fn write(
        &self,
        client: &Client,
        events: Vec<Value>,
    ) -> impl Future<Output = ()> + use<> {
        let (client, refused) = (client.clone(), self.refused.clone());
        async move {
            let writer = PatchParams::apply(WRITER).force();
            for e in events {
                let of = |at: &str| e["metadata"][at].as_str().unwrap_or_default().to_owned();
                let ns = of("namespace");
                if left_alone(&refused, &ns) {
                    continue;
                }
                let api: Api<Event> = Api::namespaced(client.clone(), &ns);
                match api.patch(&of("name"), &writer, &Patch::Apply(&e)).await {
                    Ok(_) => {}
                    Err(kube::Error::Api(e)) if e.code == 403 => {
                        tracing::warn!(namespace = %ns, error = %e, "Events may not be written: what is wrong with an Ingress is only in this log; apply the current manifest's ClusterRole");
                        let mut refused = refused.lock().unwrap_or_else(PoisonError::into_inner);
                        refused.insert(ns, Instant::now() + SAY_AGAIN);
                    }
                    Err(e) => tracing::debug!(error = %e, "cannot write an Event"),
                }
            }
        }
    }
}

/// Whether Events for `ns` were refused not long ago.
fn left_alone(refused: &Mutex<BTreeMap<String, Instant>>, ns: &str) -> bool {
    let mut refused = refused.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    refused.retain(|_, until| *until > now);
    refused.contains_key(ns)
}

fn cut(s: &str) -> String {
    if s.len() <= MAX_MESSAGE {
        return s.to_owned();
    }
    let end = (0..=MAX_MESSAGE).rev().find(|i| s.is_char_boundary(*i));
    format!("{} …", &s[..end.unwrap_or(0)])
}

/// An Event with a name of its own for each Ingress and text, so that all
/// replicas write the same one.
fn event(
    key: &Key,
    served: bool,
    words: &str,
    controller: &str,
    since: &str,
    time: &str,
    uid: Option<String>,
) -> Value {
    let short: String = key.1.chars().take(200).collect();
    let id = digest(format!("{controller}\n{words}").as_bytes(), 16);
    let name = format!("{}.{id}", short.trim_end_matches(['.', '-']));
    json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": { "namespace": key.0, "name": name },
        "involvedObject": {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "namespace": key.0,
            "name": key.1,
            "uid": uid,
        },
        "type": "Warning",
        "reason": if served { "PartlyServed" } else { "NotServed" },
        "message": words,
        "source": { "component": WRITER },
        "firstTimestamp": since,
        "lastTimestamp": time,
    })
}

/// What the ConfigMap has for `all`: namespace, Ingress and host.
#[cfg(test)]
pub(crate) fn entries_of(
    controller: &str,
    all: &[(&str, &str, &str)],
) -> BTreeMap<String, ByteString> {
    let entry = |(ns, name, host): &(&str, &str, &str)| {
        let part = packed(&[(*name, &[(*host).to_owned()][..])].into()).unwrap();
        (data_key(controller, ns), ByteString(part))
    };
    all.iter().map(entry).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(hosts: &[&str]) -> IngressStatus {
        IngressStatus {
            served: true,
            problems: Vec::new(),
            has: hosts.iter().map(|h| (*h).to_owned()).collect(),
        }
    }

    fn key(ns: &str, name: &str) -> Key {
        (ns.to_owned(), name.to_owned())
    }

    const OURS: &str = "ployrix.dev/gateway";

    /// `map` with `entries` written to it, as the API server does.
    fn after(mut map: ConfigMap, entries: BTreeMap<String, Option<Vec<u8>>>) -> ConfigMap {
        let data = map.binary_data.get_or_insert_default();
        for (ns, packed) in entries {
            let key = data_key(OURS, &ns);
            match packed {
                Some(packed) => data.insert(key, ByteString(packed)),
                None => data.remove(&key),
            };
        }
        map
    }

    /// One round: what is read, and the ConfigMap after it.
    fn round(
        held: &mut Held,
        map: ConfigMap,
        now: &BTreeMap<Key, IngressStatus>,
        oldest: &[Key],
    ) -> ConfigMap {
        round_with(held, map, now, oldest, &[])
    }

    /// The same where namespaces ask for hosts of others.
    fn round_with(
        held: &mut Held,
        map: ConfigMap,
        now: &BTreeMap<Key, IngressStatus>,
        oldest: &[Key],
        refused: &[(&str, &str)],
    ) -> ConfigMap {
        held.read(Some(&map), OURS);
        held.keep(&mut now.clone());
        let refused = refused.iter().map(|(h, ns)| ((*h).into(), (*ns).into()));
        let there = entries_in(Some(&map), OURS).collect();
        let entries = held.entries(&there, oldest, &refused.collect());
        after(map, entries)
    }

    fn written(map: &ConfigMap) -> Hosts {
        Held::default().read(Some(map), OURS).0
    }

    /// Hosts that do not compress.
    struct Dice(u64);

    impl Dice {
        fn host(&mut self) -> String {
            let mut host = String::new();
            for _ in 0..4 {
                self.0 = (self.0.wrapping_mul(0x5851_F42D_4C95_7F2D)).wrapping_add(1);
                host += &format!("{:016x}", self.0);
            }
            host + ".test"
        }

        /// As many Ingresses of `ns`, each with one.
        fn ingresses(&mut self, ns: &str, n: usize) -> BTreeMap<Key, IngressStatus> {
            let one = |i| (key(ns, &format!("i{i:05}")), has(&[&self.host()]));
            (0..n).map(one).collect()
        }
    }

    fn by_name(now: &BTreeMap<Key, IngressStatus>) -> Vec<Key> {
        now.keys().cloned().collect()
    }

    fn size(map: &ConfigMap) -> usize {
        map.binary_data
            .iter()
            .flatten()
            .map(|(_, v)| v.0.len())
            .sum()
    }

    /// A namespace that takes no Events (one that is ending) is left alone
    /// for a while, and the others are told.
    #[test]
    fn one_namespace_does_not_silence_the_others() {
        let refused = Mutex::new(BTreeMap::new());
        assert!(!left_alone(&refused, "a"));
        let now = Instant::now();
        refused
            .lock()
            .unwrap()
            .insert("a".to_owned(), now + SAY_AGAIN);
        assert!(left_alone(&refused, "a") && !left_alone(&refused, "b"));
        refused.lock().unwrap().insert("a".to_owned(), now);
        assert!(!left_alone(&refused, "a"));
        assert!(refused.lock().unwrap().is_empty());
    }

    #[test]
    fn what_is_written_down_is_read_again() {
        let mut now = BTreeMap::from([
            (key("a", "x"), has(&["a.test", "*:80/0123"])),
            (key("b", "y"), has(&["b.test"])),
            (key("b", "z"), has(&[])),
        ]);
        let oldest: Vec<Key> = now.keys().cloned().collect();
        let mut held = Held::default();
        let map = round(&mut held, ConfigMap::default(), &now, &oldest);
        let known = held.known.clone();
        assert_eq!(known.len(), 2);
        assert_eq!(written(&map), known);
        // What cannot be read costs nobody what they have.
        let broken = [("a".to_owned(), Some(b"{".to_vec()))].into();
        for broken in [
            Some(after(map.clone(), broken)),
            Some(ConfigMap::default()),
            None,
        ] {
            let (read, unsure) = held.read(broken.as_ref(), OURS);
            assert_eq!(read, known);
            assert!(unsure.is_empty());
            held.again(read.into_iter());
        }
        // Another installation's is not ours, whatever it is called.
        for other in ["x/y", "ployrix.dev/gateway.a", "ployrix.dev"] {
            assert!(
                Held::default().read(Some(&map), other).0.is_empty(),
                "{other}"
            );
        }
        // Nothing new is nothing to write; what is gone goes.
        assert_eq!(round(&mut held, map.clone(), &now, &oldest), map);
        assert!(held.has_read(Some(&map), OURS) && !held.has_read(None, OURS));
        now.remove(&key("a", "x"));
        let map = round(&mut held, map, &now, &oldest);
        assert!(!held.has_read(Some(&map), OURS));
        let left: Vec<_> = map.binary_data.iter().flatten().map(|(k, _)| k).collect();
        assert_eq!(left, [&data_key(OURS, "b")]);
    }

    /// What another replica wrote counts where two do not agree, and what
    /// this one knows beside it stays known.
    #[test]
    fn what_is_not_written_down_is_not_forgotten() {
        let all = |list: &[(&str, &str, &[&str])]| -> BTreeMap<Key, IngressStatus> {
            let of = |(ns, name, hosts): &(&str, &str, &[&str])| (key(ns, name), has(hosts));
            list.iter().map(of).collect()
        };
        let theirs = all(&[
            ("a", "x", &["a.test"]),
            ("b", "y", &["both.test", "*.wild.test", "one.zone.test"]),
        ]);
        let oldest: Vec<Key> = theirs.keys().cloned().collect();
        let map = round(&mut Held::default(), ConfigMap::default(), &theirs, &oldest);
        let mut held = Held::default();
        held.keep(&mut all(&[
            ("a", "x", &["new.test"]),
            (
                "a",
                "z",
                &["z.test", "both.test", "x.wild.test", "*.zone.test"],
            ),
        ]));
        let (known, _) = held.read(Some(&map), OURS);
        let known: Vec<_> = known
            .iter()
            .map(|(k, h)| (k.1.as_str(), h.join(" ")))
            .collect();
        let expected = [
            ("x", "a.test new.test"),
            ("z", "z.test"),
            ("y", "*.wild.test both.test one.zone.test"),
        ];
        assert_eq!(known, expected.map(|(k, h)| (k, h.to_owned())));
    }

    /// A name is on the ports that this process and the ConfigMap know: one of
    /// them may not have heard that it is on another no more.
    #[test]
    fn a_name_is_on_the_ports_that_both_know() {
        let of = |hosts: &[&str]| BTreeMap::from([(key("a", "x"), has(hosts))]);
        let oldest = [key("a", "x")];
        let first = ["a.test", "b.test:443", "c.test:80+443", "d.test"];
        let theirs = of(&first);
        let map = round(&mut Held::default(), ConfigMap::default(), &theirs, &oldest);
        let mut held = Held::default();
        held.keep(&mut of(&[
            "a.test:80+443",
            "b.test",
            "c.test:443",
            "e.test:443",
        ]));
        let (known, _) = held.read(Some(&map), OURS);
        let both = ["a.test", "b.test:-", "c.test:443", "d.test", "e.test:443"];
        assert_eq!(known[&key("a", "x")], both);
        // By the leave of all that either of them names.
        let mut leaves = ["a.test:80@x+443", "b.test"].map(str::to_owned).into();
        let said = ["a.test:80@y+443@y", "b.test:80@x"].map(str::to_owned);
        translate::both_know(&mut leaves, said.into());
        assert_eq!(leaves, ["a.test:80@x@y+443@y", "b.test:80@x"]);
        // The name counts, whatever its ports are.
        held.keep(&mut BTreeMap::from([(
            key("evil", "y"),
            has(&["b.test:80", "y.test:80"]),
        )]));
        let (known, _) = held.read(Some(&map), OURS);
        assert_eq!(known[&key("evil", "y")], ["y.test:80"]);
    }

    /// Several that have a lot leave room for whoever has little.
    #[test]
    fn a_late_namespace_with_one_host_has_room() {
        let mut dice = Dice(7);
        let mut now = BTreeMap::new();
        for ns in ["a", "b", "c", "d", "e"] {
            now.extend(dice.ingresses(ns, 4_500));
        }
        let mut held = Held::default();
        let mut map = round(&mut held, ConfigMap::default(), &now, &by_name(&now));
        for ns in ["late", "later"] {
            now.insert(key(ns, "one"), has(&[&dice.host()]));
            map = round(&mut held, map, &now, &by_name(&now));
            assert!(written(&map).contains_key(&key(ns, "one")), "{ns}");
        }
        assert!(size(&map) <= MAX_HELD_BYTES);
        assert_eq!(round(&mut held, map.clone(), &now, &by_name(&now)), map);
    }

    /// A text that is too long to be read again is not written, however
    /// little it takes.
    #[test]
    fn no_more_is_written_than_is_read() {
        let long = "a".repeat(MAX_HELD_TEXT);
        let now = BTreeMap::from([
            (key("shop", "a"), has(&["a.test"])),
            (key("shop", "b"), has(&[&long])),
            (key("shop", "c"), has(&["c.test"])),
        ]);
        let mut held = Held::default();
        let map = round(&mut held, ConfigMap::default(), &now, &by_name(&now));
        let (there, more) = Held::default().read(Some(&map), OURS);
        assert_eq!(there.into_keys().collect::<Vec<_>>(), [key("shop", "a")]);
        assert_eq!(more, ["shop".to_owned()].into());
        assert_eq!(round(&mut held, map.clone(), &now, &by_name(&now)), map);
    }

    /// Names of one owner are alike and take little; whoever has more than
    /// there is room for takes nothing from others.
    #[test]
    fn one_namespace_does_not_fill_the_config_map() {
        let mut now = BTreeMap::new();
        let mut oldest = Vec::new();
        let mut put = |now: &mut BTreeMap<_, _>, ns: &str, name: String, host: String| {
            now.insert(key(ns, &name), has(&[&host]));
            oldest.push(key(ns, &name));
            oldest.clone()
        };
        for i in 0..12_000 {
            let host = format!("customer-{i}.shop.example");
            put(&mut now, "shop", format!("ingress-{i}"), host);
        }
        let mut dice = 7_u64;
        let mut noise = || {
            dice = dice.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
            format!("{dice:016x}")
        };
        let mut before = Vec::new();
        for i in 0..8_000 {
            let host = format!("{0}{1}{2}{3}.test", noise(), noise(), noise(), noise());
            before = put(&mut now, "greedy", format!("i{i}"), host);
        }
        let mut held = Held::default();
        let map = round(&mut held, ConfigMap::default(), &now, &before);
        let there = written(&map);
        let of = |all: &Hosts, ns: &str| all.keys().filter(|(of, _)| of == ns).count();
        assert_eq!(of(&there, "shop"), 12_000);
        let greedy = of(&there, "greedy");
        assert!((4_000..8_000).contains(&greedy), "{greedy}");
        assert!(there.contains_key(&key("greedy", "i0")));
        let data = map.binary_data.as_ref().unwrap();
        let full = data[&data_key(OURS, "greedy")].0.len();
        assert!((NAMESPACE_HELD_BYTES * 9 / 10..=NAMESPACE_HELD_BYTES).contains(&full));
        assert!(size(&map) < 400 << 10);
        // Nothing changed: there is nothing to write, and this process has
        // the others in mind.
        let again = round(&mut held, map.clone(), &now, &before);
        assert_eq!(again, map);
        assert!(held.settled.is_some());
        assert_eq!(of(&held.read(Some(&map), OURS).0, "greedy"), 8_000);
        // What is written down stays, whatever comes.
        put(
            &mut now,
            "greedy",
            "older".into(),
            noise().repeat(3) + ".test",
        );
        let mut oldest = put(&mut now, "late", "b".into(), "b.test".into());
        oldest.rotate_right(2);
        let map = round(&mut Held::default(), map, &now, &oldest);
        let later = written(&map);
        assert!(there.iter().all(|(k, h)| later.get(k) == Some(h)));
        assert!(later.contains_key(&key("late", "b")));
    }

    /// Several that are full, or grow, leave what is written down of the
    /// others.
    #[test]
    fn a_full_config_map_keeps_what_it_has() {
        let mut dice = Dice(7);
        let mut now = BTreeMap::from([(key("z", "small"), has(&["z.test"]))]);
        for ns in ["m", "n", "o"] {
            now.extend(dice.ingresses(ns, 4_500));
        }
        for ns in ["a", "b", "c"] {
            now.insert(key(ns, "i00000"), has(&["first.test"]));
        }
        let mut held = Held::default();
        let map = round(&mut held, ConfigMap::default(), &now, &by_name(&now));
        let before = written(&map);
        // One Ingress that is written down already grows, others come.
        for ns in ["a", "b", "c"] {
            let many: Vec<String> = (0..2_000).map(|_| dice.host()).collect();
            let many: Vec<&str> = many.iter().map(String::as_str).collect();
            now.insert(key(ns, "i00000"), has(&many));
            now.extend(dice.ingresses(ns, 4_500).into_iter().skip(1));
        }
        let map = round(&mut held, map, &now, &by_name(&now));
        let after = written(&map);
        let others = |k: &Key| !["a", "b", "c"].contains(&&*k.0);
        let mut others = before.iter().filter(|(k, _)| others(k));
        assert!(others.all(|(k, h)| after.get(k) == Some(h)));
        assert!(size(&map) <= MAX_HELD_BYTES && size(&map) > MAX_HELD_BYTES * 9 / 10);
        // It settles.
        let map = round(&mut held, map, &now, &by_name(&now));
        assert_eq!(round(&mut held, map.clone(), &now, &by_name(&now)), map);
    }

    /// Only what another namespace asks for can be lost, so that is there
    /// first. Of a namespace with more than is written down, a process that
    /// starts knows that there is more.
    #[test]
    fn hosts_others_ask_for_are_written_first() {
        let mut dice = Dice(7);
        let mut now = dice.ingresses("shop", 6_000);
        now.insert(key("shop", "zz"), has(&["*.wild.test"]));
        now.insert(key("blog", "b"), has(&["b.test"]));
        let oldest = by_name(&now);
        let mut held = Held::default();
        let map = round(&mut held, ConfigMap::default(), &now, &oldest);
        let host = |k: &Key| now[k].has[0].clone();
        let late = [key("shop", "i05998"), key("shop", "zz")];
        assert!(late.iter().all(|k| !written(&map).contains_key(k)));
        let shop = BTreeSet::from(["shop".to_owned()]);
        assert_eq!(Held::default().read(Some(&map), OURS).1, shop);
        assert!(held.read(Some(&map), OURS).1.is_empty());

        // One of them, and a name below a wildcard.
        held.keep(&mut now.clone());
        let first = host(&late[0]);
        let refused = [(first.as_str(), "evil"), ("x.wild.test", "evil")];
        let map = round_with(&mut held, map, &now, &oldest, &refused);
        let there = written(&map);
        assert!(late.iter().all(|k| there.contains_key(k)));
        assert!(there.contains_key(&key("blog", "b")));
        assert!(there.len() > 4_000);
        // Another replica finds nothing to do, and nobody goes back.
        let mut other = Held::default();
        for held in [&mut held, &mut other] {
            let same = round_with(held, map.clone(), &now, &oldest, &refused);
            assert_eq!(same, map);
            assert_eq!(round(held, map.clone(), &now, &oldest), map);
        }

        // There is room for all again.
        now.retain(|k, _| late.contains(k));
        let map = round(&mut held, map, &now, &oldest);
        assert!(Held::default().read(Some(&map), OURS).1.is_empty());
        assert_eq!(written(&map).len(), 2);
        // What nobody can read may have been anything.
        let broken = after(map, [("shop".to_owned(), Some(b"{".to_vec()))].into());
        assert_eq!(Held::default().read(Some(&broken), OURS).1, shop);
    }

    /// An entry that says what is known stays as another version of the
    /// compressor made it, also when this one would need more room.
    #[test]
    fn another_compressor_is_no_reason_to_write() {
        let now = Dice(7).ingresses("shop", 6_000);
        let oldest = by_name(&now);
        let fits = |level: u32, n: usize| {
            let mut part: BTreeMap<&str, &[String]> = (now.iter().take(n))
                .map(|(k, st)| (k.1.as_str(), &st.has[..]))
                .collect();
            part.insert(NOT_ALL, &[]);
            let mut out = GzEncoder::new(Vec::new(), Compression::new(level));
            out.write_all(&serde_json::to_vec(&part).unwrap()).unwrap();
            out.finish().unwrap()
        };
        let mut held = Held::default();
        let ours = round(&mut held, ConfigMap::default(), &now, &oldest);
        let n = written(&ours).len();
        // More than this one finds room for.
        let more = fits(6, n + 40);
        assert!(more.len() > NAMESPACE_HELD_BYTES);
        let map = after(
            ConfigMap::default(),
            [("shop".to_owned(), Some(more))].into(),
        );
        assert_eq!(round(&mut held, map.clone(), &now, &oldest), map);
        // Nor is the order somebody else has them in.
        let two = BTreeMap::from([(key("a", "x"), has(&["b.test", "a.test"]))]);
        let map = round(&mut held, ConfigMap::default(), &two, &[key("a", "x")]);
        let turned = BTreeMap::from([(key("a", "x"), has(&["a.test", "b.test"]))]);
        assert_eq!(
            round(&mut Held::default(), map.clone(), &turned, &[key("a", "x")]),
            map
        );
    }

    /// Two that never agree do not keep each other busy.
    #[test]
    fn writes_are_not_endless() {
        let mut held = Held::default();
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let first = (0..100).filter(|_| held.may_write(start)).count();
        assert_eq!(first, WRITES_AT_ONCE as usize);
        let hour = (1..=3600).filter(|s| held.may_write(at(*s))).count();
        assert!((359..=361).contains(&hour), "{hour}");
        // Whoever has been quiet may write at once.
        assert!((0..5).all(|_| held.may_write(at(7200))));
    }

    #[test]
    fn addresses_are_those_of_the_service_that_leads_here() {
        let service = |ns: &str, name: &str, kind: &str, ingress: Value| {
            let s = json!({ "metadata": { "namespace": ns, "name": name }, "spec": { "type": kind },
                "status": { "loadBalancer": { "ingress": ingress } } });
            Arc::new(serde_json::from_value::<Service>(s).expect("service"))
        };
        let slice = |ns: &str, of: &str, ip: &str| {
            let s = json!({ "metadata": { "namespace": ns, "name": of,
                    "labels": { "kubernetes.io/service-name": of } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": [ip], "conditions": { "ready": false } }] });
            Arc::new(serde_json::from_value::<EndpointSlice>(s).expect("slice"))
        };
        let services = [
            service(
                "gw",
                "web",
                "LoadBalancer",
                json!([{ "ip": "203.0.113.7" }, { "hostname": "LB.example.com" }]),
            ),
            service("gw", "admin", "ClusterIP", json!([{ "ip": "203.0.113.8" }])),
            service(
                "gw",
                "other",
                "LoadBalancer",
                json!([{ "ip": "203.0.113.9" }]),
            ),
            service(
                "a",
                "web",
                "LoadBalancer",
                json!([{ "ip": "203.0.113.10" }]),
            ),
        ];
        let slices = [
            slice("gw", "web", "10.0.0.5"),
            slice("gw", "admin", "10.0.0.5"),
            slice("gw", "other", "10.0.0.6"),
            // Anybody may write a slice that names our address.
            slice("a", "web", "10.0.0.5"),
        ];
        let own = ["10.0.0.5".parse().expect("ip")];
        let found = addresses(&services, &slices, "gw", &own);
        assert_eq!(
            found,
            ["203.0.113.7", "lb.example.com"].map(|a| a.parse::<Address>().expect(a))
        );
        assert_eq!(found[0].of_ingress(), json!({ "ip": "203.0.113.7" }));
        assert_eq!(
            found[1].of_gateway(),
            json!({ "type": "Hostname", "value": "lb.example.com" })
        );
        assert!(addresses(&services, &slices, "gw", &[]).is_empty());
        for bad in ["", "a_b", "-a.test", "a..b", "http://a.test"] {
            assert!(bad.parse::<Address>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_problem_is_said_once_until_it_changes() {
        let mut st = has(&["a.test"]);
        st.problems = vec!["one".into(), "ü".repeat(900)];
        let mut now = BTreeMap::from([(key("a", "web"), st)]);
        let mut told = Told::default();
        let mut due = |now: &BTreeMap<Key, IngressStatus>, t: &str| {
            told.due(now, "me", t, |_| Some("u1".into()))
        };
        let first = due(&now, "2026-01-01T00:00:00Z");
        assert_eq!(first.len(), 1);
        let e = serde_json::from_value::<Event>(first[0].clone()).expect("an Event");
        assert_eq!(e.reason.as_deref(), Some("PartlyServed"));
        assert_eq!(e.involved_object.uid.as_deref(), Some("u1"));
        assert!(e.message.expect("message").len() <= 1_024);
        assert!(due(&now, "2026-01-01T00:01:00Z").is_empty());
        let web = now.get_mut(&key("a", "web")).expect("web");
        (web.served, web.problems) = (false, vec!["two".into()]);
        let second = due(&now, "2026-01-01T00:02:00Z");
        assert_eq!(second[0]["reason"], "NotServed");
        assert_ne!(second[0]["metadata"]["name"], first[0]["metadata"]["name"]);
        now.clear();
        assert!(due(&now, "2026-01-01T00:03:00Z").is_empty());
        assert!(!told.any());
    }
}
