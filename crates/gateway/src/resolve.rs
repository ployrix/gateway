//! Turning target names into addresses, on the control path only.
//!
//! Names are resolved when a document is applied and again on a timer.
//! Requests read the addresses compiled into the snapshot and never wait on
//! a lookup. A lookup that fails or returns nothing keeps the addresses the
//! name had before for at most [`MAX_STALE_PASSES`] passes in a row, so a
//! resolver hiccup does not empty an upstream, while a container that is
//! gone stops receiving traffic before its address can be handed to
//! another container. A name without addresses has no endpoints (its route
//! answers 503 until it resolves).
//!
//! System lookups (`getaddrinfo`) run on blocking threads and cannot be
//! cancelled; at most [`MAX_CONCURRENT_LOOKUPS`] run at once, and a
//! timed-out lookup keeps its slot until it really ends.

use crate::endpoint::EndpointAddr;
use ployrix_gateway_config::{GatewayConfig, HttpsAddress, HttpsHost, TargetAddress, bounds};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Failed passes in a row after which a name's previous addresses are
/// dropped.
pub const MAX_STALE_PASSES: u32 = 3;
/// System lookups running at the same time, per gateway process.
pub const MAX_CONCURRENT_LOOKUPS: usize = 32;

/// Consecutive failed passes per name.
pub type Failures = BTreeMap<Name, u32>;

/// Key of a target name.
pub type Name = (String, u16);

/// Current addresses of every name in use.
pub type Resolved = BTreeMap<Name, Arc<[SocketAddr]>>;

pub type LookupFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;

/// Looks up one name. The default uses the system resolver
/// (`getaddrinfo`, which inside a container goes to Docker's DNS); tests and
/// embedders can supply their own.
#[derive(Clone)]
pub struct Lookup(Arc<dyn Fn(String, u16) -> LookupFuture + Send + Sync>);

impl Lookup {
    pub fn new(f: impl Fn(String, u16) -> LookupFuture + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub fn call(&self, host: String, port: u16) -> LookupFuture {
        (self.0)(host, port)
    }
}

impl std::fmt::Debug for Lookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lookup")
    }
}

pub fn system_lookup() -> Lookup {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS));
    Lookup::new(move |host, port| {
        let slots = slots.clone();
        Box::pin(async move {
            let permit = slots
                .acquire_owned()
                .await
                .map_err(|_| std::io::Error::other("resolver closed"))?;
            tokio::task::spawn_blocking(move || {
                // Held until getaddrinfo returns, even if the caller gave up.
                let _permit = permit;
                let addrs: Vec<SocketAddr> =
                    std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))?.collect();
                not_this_machine(&host, addrs)
            })
            .await
            .map_err(std::io::Error::other)?
        })
    })
}

/// Connects to `host:port`, looked up now, by the rule for the names of
/// targets: only `localhost` stands for this machine.
#[cfg(feature = "hosting")]
pub(crate) async fn connect(address: &str) -> std::io::Result<tokio::net::TcpStream> {
    if address.parse::<SocketAddr>().is_ok() {
        return tokio::net::TcpStream::connect(address).await;
    }
    let found = tokio::net::lookup_host(address).await?.collect();
    let host = address.rsplit_once(':').map_or(address, |(h, _)| h);
    tokio::net::TcpStream::connect(not_this_machine(host, found)?.as_slice()).await
}

/// What a system lookup may hand on for `host`: a name other than
/// `localhost` never stands for this machine, a link-local address or a
/// cloud metadata service (loopback, `169.254.0.0/16`, `fe80::/10`, the
/// IPv6 metadata address, `100.100.100.200`), nor for an IPv6 address
/// that carries one of those IPv4 addresses inside it (NAT64
/// `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-compatible `::a.b.c.d`): a
/// translator on the path would deliver it there. Whoever may edit targets but not point them
/// at this machine (the panel refuses those addresses to non-owners) could
/// otherwise use any DNS record they control, change it after the document
/// was applied, or write the address as a number the resolver reads
/// (`0x7f.0.0.1`). An operator who wants a local target writes the address
/// itself or `localhost`.
fn not_this_machine(host: &str, addrs: Vec<SocketAddr>) -> std::io::Result<Vec<SocketAddr>> {
    let name = host.trim_end_matches('.');
    if name.eq_ignore_ascii_case("localhost")
        || name
            .get(name.len().saturating_sub(10)..)
            .is_some_and(|end| end.eq_ignore_ascii_case(".localhost"))
    {
        return Ok(addrs);
    }
    let found = addrs.len();
    let kept: Vec<SocketAddr> = addrs.into_iter().filter(|a| !local(a.ip())).collect();
    if kept.is_empty() && found > 0 {
        return Err(std::io::Error::other(
            "the name resolves only to this machine or link-local addresses; \
             write the address itself or `localhost` for a local target",
        ));
    }
    Ok(kept)
}

/// The rule itself is shared with the panel, which applies it to what a
/// non-owner writes.
fn local(ip: std::net::IpAddr) -> bool {
    ployrix_gateway_config::local_or_metadata_address(ip)
}

/// Result of one resolution pass.
#[derive(Debug, Default)]
pub struct Pass {
    pub resolved: Resolved,
    pub failures: Failures,
    /// One line per name that did not resolve this time.
    pub problems: Vec<String>,
}

/// Resolves every name of `cfg` in parallel, each bounded by the document's
/// resolver timeout. Failures fall back to `previous` while the name has
/// failed fewer than [`MAX_STALE_PASSES`] passes in a row.
pub async fn resolve_all(
    cfg: &GatewayConfig,
    lookup: &Lookup,
    previous: &Resolved,
    failures: &Failures,
) -> Pass {
    let timeout = Duration::from_millis(cfg.resolver.timeout_ms);
    let tasks: Vec<_> = cfg
        .target_names()
        .into_iter()
        .map(|(host, port)| {
            let name: Name = (host.to_owned(), port);
            let fut = lookup.call(name.0.clone(), port);
            let task = tokio::spawn(async move { tokio::time::timeout(timeout, fut).await });
            (name, task)
        })
        .collect();

    let mut pass = Pass::default();
    for (name, task) in tasks {
        let outcome = match task.await {
            Ok(Ok(Ok(addrs))) => usable(addrs).ok_or_else(|| "no usable address".to_owned()),
            Ok(Ok(Err(e))) => Err(e.to_string()),
            Ok(Err(_)) => Err(format!("no answer within {} ms", timeout.as_millis())),
            Err(e) => Err(format!("lookup task failed: {e}")),
        };
        match outcome {
            Ok(addrs) => {
                pass.resolved.insert(name, addrs);
            }
            Err(why) => {
                let failed = failures.get(&name).copied().unwrap_or(0).saturating_add(1);
                pass.failures.insert(name.clone(), failed);
                let kept = previous
                    .get(&name)
                    .filter(|_| failed < MAX_STALE_PASSES)
                    .cloned();
                pass.problems.push(format!(
                    "target {}:{} did not resolve ({why}); {}",
                    name.0,
                    name.1,
                    if kept.is_some() {
                        "keeping its previous addresses"
                    } else {
                        "it gets no traffic until it resolves"
                    }
                ));
                if let Some(addrs) = kept {
                    pass.resolved.insert(name, addrs);
                }
            }
        }
    }
    pass
}

/// Drops addresses that can never be a target, removes duplicates, sorts
/// for a stable order and caps the count.
fn usable(addrs: Vec<SocketAddr>) -> Option<Arc<[SocketAddr]>> {
    let mut out: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| !a.ip().is_unspecified() && !a.ip().is_multicast() && a.port() != 0)
        .collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(bounds::MAX_ADDRESSES_PER_NAME);
    (!out.is_empty()).then(|| out.into())
}

/// One concrete endpoint of an upstream after names are expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expanded {
    pub address: EndpointAddr,
    pub weight: u32,
    /// The target name this address came from, if any.
    pub name: Option<Arc<str>>,
}

/// Expands every upstream's targets into concrete addresses. A name with
/// several addresses gives each of them the target's weight. An address
/// reached twice in one upstream (a name resolving to a listed IP, or two
/// names to one IP) keeps its first occurrence.
pub fn expand(cfg: &GatewayConfig, resolved: &Resolved) -> HashMap<Arc<str>, Vec<Expanded>> {
    cfg.upstreams
        .iter()
        .map(|u| {
            let mut out: Vec<Expanded> = Vec::with_capacity(u.targets.len());
            let mut push = |e: Expanded| {
                if !out.iter().any(|x| x.address.same_socket(&e.address)) {
                    out.push(e);
                }
            };
            // Validated: a name TLS can ask for, or an IP address.
            let sni = u.tls.as_ref().and_then(|t| t.server_name.as_deref());
            for t in &u.targets {
                match &t.address {
                    TargetAddress::Https(HttpsAddress { host, port }) => {
                        let (label, addrs, own) = match host {
                            HttpsHost::Ip(ip) => {
                                (None, vec![SocketAddr::new(*ip, *port)], ip.to_string())
                            }
                            HttpsHost::Name(name) => (
                                Some(Arc::from(format!("{name}:{port}"))),
                                resolved
                                    .get(&(name.clone(), *port))
                                    .map(|a| a.to_vec())
                                    .unwrap_or_default(),
                                name.clone(),
                            ),
                        };
                        for a in addrs {
                            if let Some(address) = EndpointAddr::tls(a, sni.unwrap_or(&own)) {
                                push(Expanded {
                                    address,
                                    weight: t.weight,
                                    name: label.clone(),
                                });
                            }
                        }
                    }
                    TargetAddress::Ip(a) => push(Expanded {
                        address: EndpointAddr::Tcp(*a),
                        weight: t.weight,
                        name: None,
                    }),
                    TargetAddress::Unix(p) => {
                        // Validation bounds the path, so this always builds.
                        if let Some(address) = EndpointAddr::unix(p) {
                            push(Expanded {
                                address,
                                weight: t.weight,
                                name: None,
                            });
                        }
                    }
                    TargetAddress::Name { host, port } => {
                        let label: Arc<str> = format!("{host}:{port}").into();
                        let addrs = resolved
                            .get(&(host.clone(), *port))
                            .map(|a| &a[..])
                            .unwrap_or_default();
                        for a in addrs {
                            push(Expanded {
                                address: EndpointAddr::Tcp(*a),
                                weight: t.weight,
                                name: Some(label.clone()),
                            });
                        }
                    }
                }
            }
            (Arc::from(u.id.as_str()), out)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// The same for a connection to a PHP pool: `127.1` is a name here, and
    /// the system reads it as a number.
    #[cfg(feature = "hosting")]
    #[tokio::test]
    async fn a_name_does_not_connect_to_this_machine() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = l.local_addr().expect("address").port();
        for fine in ["127.0.0.1", "localhost"] {
            super::connect(&format!("{fine}:{port}")).await.expect(fine);
        }
        let refused = super::connect(&format!("127.1:{port}")).await;
        let why = refused.expect_err("connected").to_string();
        assert!(why.contains("only to this machine"), "{why}");
    }

    #[test]
    fn a_name_never_stands_for_this_machine_or_a_link_local_address() {
        let a = |s: &str| -> SocketAddr { s.parse().expect("address") };
        for bad in [
            "127.0.0.1:80",
            "127.8.9.1:80",
            "169.254.169.254:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
            "0.0.0.0:80",
            // A metadata service outside the link-local range.
            "100.100.100.200:80",
            "[::ffff:100.100.100.200]:80",
            // IPv6 forms that carry such an IPv4 address: NAT64, 6to4,
            // IPv4-compatible.
            "[64:ff9b::7f00:1]:80",
            "[64:ff9b::127.0.0.1]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[64:ff9b::100.100.100.200]:80",
            "[64:ff9b::]:80",
            "[2002:7f00:1::]:80",
            "[2002:7f00:1:5::9]:80",
            "[2002:a9fe:a9fe::1]:80",
            "[2002:6464:64c8::1]:80",
            "[::127.0.0.1]:80",
            "[::169.254.169.254]:80",
            "[::100.100.100.200]:80",
        ] {
            for name in [
                "x.attacker.example",
                "0x7f.0.0.1",
                "localhost.example",
                "notlocalhost",
            ] {
                assert!(
                    not_this_machine(name, vec![a(bad)]).is_err(),
                    "{name} {bad}"
                );
            }
            for name in ["localhost", "LOCALHOST.", "app.localhost"] {
                assert_eq!(
                    not_this_machine(name, vec![a(bad)]).unwrap(),
                    [a(bad)],
                    "{name}"
                );
            }
        }
        // Other addresses of the same name stay; private ranges are targets.
        let mixed = vec![a("127.0.0.1:80"), a("10.0.0.5:80"), a("[fd12::5]:80")];
        assert_eq!(
            not_this_machine("app.internal", mixed).unwrap(),
            [a("10.0.0.5:80"), a("[fd12::5]:80")]
        );
        // The same IPv6 forms around an ordinary address are targets.
        for fine in [
            "100.100.100.201:80",
            "100.64.0.1:80",
            "[64:ff9b::c000:201]:80",
            "[64:ff9b::10.0.0.5]:80",
            "[2002:c000:201::1]:80",
            "[2002:a00:5::1]:80",
            "[::192.0.2.1]:80",
            "[2001:db8::7f00:1]:80",
        ] {
            assert_eq!(
                not_this_machine("app.internal", vec![a(fine)]).unwrap(),
                [a(fine)],
                "{fine}"
            );
        }
        assert!(
            not_this_machine("app.internal", Vec::new())
                .unwrap()
                .is_empty()
        );
    }

    use super::*;

    fn cfg(targets: &str) -> GatewayConfig {
        let doc = format!(
            r#"{{"version":1,"upstreams":[{{"id":"u","tenant":"t","targets":{targets}}}]}}"#
        );
        GatewayConfig::from_json(doc.as_bytes()).expect("valid")
    }

    fn table(entries: &[(&str, &[&str])]) -> Lookup {
        let map: HashMap<String, Vec<SocketAddr>> = entries
            .iter()
            .map(|(h, a)| {
                (
                    (*h).to_owned(),
                    a.iter().map(|s| s.parse().expect("addr")).collect(),
                )
            })
            .collect();
        let map = Arc::new(map);
        Lookup::new(move |host, port| {
            let map = map.clone();
            Box::pin(async move {
                map.get(&host)
                    .map(|a| a.iter().map(|x| SocketAddr::new(x.ip(), port)).collect())
                    .ok_or_else(|| std::io::Error::other("not found"))
            })
        })
    }

    #[tokio::test]
    async fn names_expand_to_every_usable_address_with_the_target_weight() {
        let c = cfg(r#"[{"address":"App.Internal:8080","weight":3},{"address":"10.0.0.9:80"}]"#);
        let lookup = table(&[("app.internal", &["10.0.0.2:0", "0.0.0.0:0", "10.0.0.1:0"])]);
        let pass = resolve_all(&c, &lookup, &Resolved::new(), &Failures::new()).await;
        assert!(pass.problems.is_empty());
        let e = &expand(&c, &pass.resolved)["u"];
        let got: Vec<(String, u32, Option<&str>)> = e
            .iter()
            .map(|x| (x.address.to_string(), x.weight, x.name.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("10.0.0.1:8080".into(), 3, Some("app.internal:8080")),
                ("10.0.0.2:8080".into(), 3, Some("app.internal:8080")),
                ("10.0.0.9:80".into(), 1, None),
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_lookup_keeps_previous_addresses_or_leaves_none() {
        let c = cfg(r#"[{"address":"gone:80"},{"address":"never:80"}]"#);
        let mut previous = Resolved::new();
        previous.insert(
            ("gone".into(), 80),
            Arc::from(vec!["10.0.0.5:80".parse().expect("addr")]),
        );
        let pass = resolve_all(&c, &table(&[]), &previous, &Failures::new()).await;
        assert_eq!(pass.problems.len(), 2);
        let e = &expand(&c, &pass.resolved)["u"];
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].address.to_string(), "10.0.0.5:80");
    }

    #[tokio::test]
    async fn slow_lookups_time_out() {
        let mut c = cfg(r#"[{"address":"slow:80"}]"#);
        c.resolver.timeout_ms = 100;
        let lookup = Lookup::new(|_, _| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(Vec::new())
            })
        });
        let started = std::time::Instant::now();
        let pass = resolve_all(&c, &lookup, &Resolved::new(), &Failures::new()).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            pass.problems[0].contains("no answer within 100 ms"),
            "{:?}",
            pass.problems
        );
        assert!(pass.resolved.is_empty());
    }

    #[tokio::test]
    async fn the_system_resolver_finds_localhost() {
        let addrs = system_lookup()
            .call("localhost".into(), 80)
            .await
            .expect("localhost resolves");
        assert!(addrs.iter().all(|a| a.ip().is_loopback() && a.port() == 80));
        assert!(!addrs.is_empty());
    }
}
