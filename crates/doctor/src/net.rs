//! Which addresses a probe may connect to, and name resolution done once
//! per name (the answer is pinned: a second, different answer can never
//! redirect a probe, which is what DNS rebinding relies on).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

/// Whether an address is on the public internet. The same rules as the
/// gateway's outbound guard (`api_gateway::outbound::is_public`); a test
/// compares the two.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) {
                let o = v6.octets();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[12], o[13], o[14], o[15],
                )));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0))
                || s[0] == 0x2002
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1)
                || (s[0] == 0x0100 && s[1..4].iter().all(|x| *x == 0))
                || s[..6].iter().all(|x| *x == 0))
        }
    }
}

/// How an address may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Public,
    /// Loopback, private ranges, unique-local IPv6, carrier NAT: only for
    /// the gateway's own names and only when the operator allows it.
    Private,
    /// Never: link-local (cloud metadata services live there), unspecified,
    /// multicast, broadcast.
    Forbidden,
}

pub fn classify(ip: IpAddr) -> Class {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let forbidden = match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.is_unspecified()
                || v6.is_multicast()
                // AWS's IPv6 metadata address lives in fd00:ec2::/32.
                || (v6.segments()[0] == 0xfd00 && v6.segments()[1] == 0x0ec2)
        }
    };
    if forbidden {
        Class::Forbidden
    } else if is_public(ip) {
        Class::Public
    } else {
        Class::Private
    }
}

/// Turns a name into addresses.
pub trait Resolve: Send + Sync {
    fn lookup(&self, host: &str) -> impl Future<Output = Result<Vec<IpAddr>, String>> + Send;
}

/// The system resolver, bounded by a deadline.
#[derive(Debug, Clone, Copy)]
pub struct SystemResolver {
    pub timeout: Duration,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
        }
    }
}

impl Resolve for SystemResolver {
    async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let r = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, 0)))
            .await
            .map_err(|_| format!("no DNS answer in {} s", self.timeout.as_secs()))?
            .map_err(|e| e.to_string())?;
        let mut v: Vec<IpAddr> = r.map(|a| a.ip()).collect();
        v.sort();
        v.dedup();
        Ok(v)
    }
}

/// Why a name or address is not probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The name did not resolve.
    Unresolved(String),
    /// An answer is not allowed (`addr` and why).
    Address(IpAddr, &'static str),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved(e) => write!(f, "does not resolve: {e}"),
            Self::Address(ip, why) => write!(f, "resolves to {ip}, {why}"),
        }
    }
}

/// Which names may resolve to private addresses.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// The operator allows probing private addresses (`--allow-private`)…
    pub allow_private: bool,
    /// …for these names only: the gateway's own (exact or `*.` patterns
    /// of the document's routes and certificates, plus `--domain` names).
    pub own_names: Vec<String>,
}

impl Policy {
    fn owns(&self, host: &str) -> bool {
        self.own_names.iter().any(|p| {
            p == host
                || p.strip_prefix("*.").is_some_and(|base| {
                    host.strip_suffix(base)
                        .and_then(|l| l.strip_suffix('.'))
                        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
                })
        })
    }

    /// Whether `ip`, an answer for `host`, may be connected to.
    pub fn allows(&self, host: &str, ip: IpAddr) -> Result<(), Refused> {
        match classify(ip) {
            Class::Public => Ok(()),
            Class::Forbidden => Err(Refused::Address(
                ip,
                "a link-local, metadata, multicast or unspecified address (never probed)",
            )),
            Class::Private if self.allow_private && self.owns(host) => Ok(()),
            Class::Private if self.allow_private => Err(Refused::Address(
                ip,
                "a private address of a name that is not the gateway's own",
            )),
            Class::Private => Err(Refused::Address(
                ip,
                "a private or loopback address (allow with --allow-private for the gateway's own names)",
            )),
        }
    }
}

/// Resolves each name once and keeps the answer for the whole run.
#[derive(Debug)]
pub struct Pinned<R> {
    resolver: R,
    policy: Policy,
    answers: Mutex<HashMap<String, Result<Vec<IpAddr>, Refused>>>,
}

impl<R: Resolve> Pinned<R> {
    pub fn new(resolver: R, policy: Policy) -> Self {
        Self {
            resolver,
            policy,
            answers: Mutex::new(HashMap::new()),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The vetted addresses of `host` (a name or an IP literal). Every
    /// answer must be allowed: a mix of public and private answers is
    /// refused as a whole.
    pub async fn vet(&self, host: &str) -> Result<Vec<IpAddr>, Refused> {
        if let Ok(ip) = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            return self.policy.allows(host, ip).map(|()| vec![ip]);
        }
        let key = host.to_ascii_lowercase();
        if let Some(a) = self
            .answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return a.clone();
        }
        let answer = match self.resolver.lookup(&key).await {
            Err(e) => Err(Refused::Unresolved(e)),
            Ok(ips) if ips.is_empty() => Err(Refused::Unresolved("no address".into())),
            Ok(ips) => ips
                .iter()
                .try_for_each(|ip| self.policy.allows(&key, *ip))
                .map(|()| ips),
        };
        self.answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert(answer)
            .clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Answers from a fixed list, in turn, counting the lookups.
    #[derive(Debug, Default)]
    pub struct Scripted {
        pub answers: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
        pub calls: AtomicUsize,
    }

    impl Scripted {
        pub fn with(entries: &[(&str, &[&[&str]])]) -> Self {
            let s = Self::default();
            for (host, turns) in entries {
                s.answers.lock().expect("lock").insert(
                    (*host).to_owned(),
                    turns
                        .iter()
                        .map(|t| t.iter().map(|a| a.parse().expect("ip")).collect())
                        .collect(),
                );
            }
            s
        }
    }

    impl Resolve for Scripted {
        async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut m = self.answers.lock().expect("lock");
            match m.get_mut(host) {
                Some(turns) if turns.len() > 1 => Ok(turns.remove(0)),
                Some(turns) => Ok(turns[0].clone()),
                None => Err("NXDOMAIN".into()),
            }
        }
    }

    #[test]
    fn same_rules_as_the_gateways_outbound_guard() {
        for a in [
            "8.8.8.8",
            "1.1.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.8",
            "198.18.0.1",
            "240.0.0.1",
            "0.1.2.3",
            "224.0.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "fd00:ec2::254",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            "64:ff9b::808:808",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "100::1",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "2606:4700::1111",
            "ff02::1",
        ] {
            let ip: IpAddr = a.parse().expect("ip");
            assert_eq!(
                is_public(ip),
                ployrix_gateway::api_gateway::outbound::is_public(ip),
                "{a}"
            );
        }
    }

    #[test]
    fn metadata_link_local_and_loopback_are_classified() {
        let c = |a: &str| classify(a.parse().expect("ip"));
        assert_eq!(c("169.254.169.254"), Class::Forbidden);
        assert_eq!(c("fd00:ec2::254"), Class::Forbidden);
        assert_eq!(c("fe80::1"), Class::Forbidden);
        assert_eq!(c("::ffff:169.254.169.254"), Class::Forbidden);
        assert_eq!(c("127.0.0.1"), Class::Private);
        assert_eq!(c("fd00::1"), Class::Private);
        assert_eq!(c("10.1.2.3"), Class::Private);
        assert_eq!(c("8.8.8.8"), Class::Public);
    }

    #[tokio::test]
    async fn private_answers_are_refused_unless_allowed_for_own_names() {
        let r = Scripted::with(&[
            ("site.example.com", &[&["127.0.0.1"]]),
            ("other.example.com", &[&["10.0.0.5"]]),
            ("meta.example.com", &[&["169.254.169.254"]]),
            ("ula.example.com", &[&["fd00::5"]]),
        ]);
        let p = Pinned::new(r, Policy::default());
        assert!(
            matches!(p.vet("site.example.com").await, Err(Refused::Address(..))),
            "loopback"
        );
        assert!(p.vet("ula.example.com").await.is_err(), "fd00::/8");
        assert!(p.vet("169.254.169.254").await.is_err(), "metadata literal");

        let r = Scripted::with(&[
            ("site.example.com", &[&["127.0.0.1"]]),
            ("other.example.com", &[&["10.0.0.5"]]),
            ("meta.example.com", &[&["169.254.169.254"]]),
        ]);
        let p = Pinned::new(
            r,
            Policy {
                allow_private: true,
                own_names: vec!["*.example.com".into()],
            },
        );
        assert!(p.vet("site.example.com").await.is_ok(), "own name, allowed");
        assert!(p.vet("meta.example.com").await.is_err(), "metadata never");
        assert!(
            p.vet("deep.site.example.com").await.is_err(),
            "unresolved here"
        );
        let p2 = Pinned::new(
            Scripted::with(&[("other.test", &[&["10.0.0.5"]])]),
            Policy {
                allow_private: true,
                own_names: vec!["site.test".into()],
            },
        );
        assert!(p2.vet("other.test").await.is_err(), "not the gateway's own");
    }

    #[tokio::test]
    async fn a_rebinding_answer_is_never_seen() {
        // First answer public, every later one private: the name is looked
        // up once and the first answer is used for the whole run.
        let r = Scripted::with(&[("rebind.example.com", &[&["93.184.216.34"], &["127.0.0.1"]])]);
        let p = Pinned::new(r, Policy::default());
        let first = p.vet("rebind.example.com").await.expect("public");
        let second = p.vet("rebind.example.com").await.expect("pinned");
        assert_eq!(first, second);
        assert_eq!(p.resolver.calls.load(Ordering::SeqCst), 1);
        // A mix of public and private answers is refused as a whole.
        let r = Scripted::with(&[("mixed.example.com", &[&["93.184.216.34", "10.0.0.1"]])]);
        let p = Pinned::new(r, Policy::default());
        assert!(p.vet("mixed.example.com").await.is_err());
    }
}
