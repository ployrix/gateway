//! Target selection for an upstream.
//!
//! Round robin follows a smooth weighted order computed once when a
//! snapshot is compiled; least connections reads each target's in-flight
//! count; consistent hashing scores every target against the client
//! address (rendezvous hashing). None of them takes a lock on the request
//! path. Every pick goes through the target's active health and passive
//! breaker and returns an [`Attempt`] that keeps the in-flight count and
//! reports the outcome to the breaker.

use crate::endpoint::EndpointAddr;
use crate::health::{Admission, TargetHealth, now_ms};
use ployrix_gateway_config::{Balancing, PassiveHealth};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
pub struct Endpoint {
    pub address: EndpointAddr,
    /// The target name the address was resolved from, if any.
    pub name: Option<Arc<str>>,
    pub health: Arc<TargetHealth>,
}

#[derive(Debug)]
pub struct Balancer {
    endpoints: Vec<Endpoint>,
    weights: Vec<u32>,
    /// Per endpoint: a hash of its identity (name when it has one, so a
    /// container that gets a new address keeps its clients).
    ids: Vec<u64>,
    /// Per endpoint: its URI authority, formatted once rather than per
    /// request (`None` only for an address that cannot be one).
    authorities: Vec<Option<http::uri::Authority>>,
    /// Indexes into `endpoints`, in smooth weighted round-robin order.
    schedule: Vec<u32>,
    cursor: AtomicUsize,
    balancing: Balancing,
    passive: Option<PassiveHealth>,
}

/// One request sent to a target. Dropping it ends the in-flight count; a
/// trial without a reported outcome frees the trial slot.
#[derive(Debug)]
pub struct Attempt {
    pub address: EndpointAddr,
    idx: u32,
    has_authority: bool,
    health: Arc<TargetHealth>,
    passive: Option<PassiveHealth>,
    trial: bool,
    reported: bool,
}

impl Attempt {
    /// Whether `address` has a valid URI authority ([`EndpointAddr::authority`]).
    #[inline]
    pub fn has_authority(&self) -> bool {
        self.has_authority
    }

    /// The target's place among the balancer's endpoints.
    #[inline]
    pub fn index(&self) -> usize {
        self.idx as usize
    }

    /// `address` as a URI authority, cloned only when needed (`h2c` or `CONNECT`).
    #[inline]
    pub fn authority(&self, balancer: &Balancer) -> Option<http::uri::Authority> {
        balancer.authorities.get(self.idx as usize)?.clone()
    }

    /// Counts the answer sent for this attempt (the target's own, or the
    /// gateway's 502 or 504 when the target failed).
    #[inline]
    pub fn count(&self, status: http::StatusCode) {
        self.health.count_response(status.as_u16());
    }

    /// Reports whether the target answered (response headers arrived).
    #[inline]
    pub fn report(&mut self, ok: bool) {
        if let Some(p) = &self.passive {
            self.health.passive_result(ok, self.trial, p, now_ms());
        }
        self.reported = true;
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.health.end();
        if self.trial && !self.reported {
            self.health.release_trial();
        }
    }
}

impl Balancer {
    /// `weights[i]` belongs to `endpoints[i]`. Weights must be at least 1;
    /// the config validation bounds their sum.
    pub fn new(
        endpoints: Vec<Endpoint>,
        weights: &[u32],
        balancing: Balancing,
        passive: Option<PassiveHealth>,
    ) -> Self {
        assert_eq!(endpoints.len(), weights.len(), "one weight per endpoint");
        let g = weights.iter().copied().fold(0, gcd).max(1);
        let w: Vec<i64> = weights.iter().map(|w| i64::from(w / g)).collect();
        let ids = endpoints
            .iter()
            .map(|e| match &e.name {
                Some(n) => fnv(n.as_bytes()) ^ e.address.port().map_or(0, u64::from),
                None => fnv(e.address.to_string().as_bytes()),
            })
            .collect();
        let authorities = endpoints.iter().map(|e| e.address.authority()).collect();
        Self {
            authorities,
            schedule: if balancing == Balancing::RoundRobin {
                smooth_schedule(&w)
            } else {
                Vec::new()
            },
            weights: weights.to_vec(),
            ids,
            endpoints,
            cursor: AtomicUsize::new(0),
            balancing,
            passive,
        }
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// Whether endpoint `i` may get a request now (active health and the
    /// breaker), without taking the breaker's trial slot.
    fn available(&self, i: usize, now: u64, exclude: Option<&EndpointAddr>) -> bool {
        let e = &self.endpoints[i];
        e.health.is_healthy()
            && exclude != Some(&e.address)
            && (self.passive.is_none() || e.health.may_admit(now))
    }

    /// Whether any endpoint may get a request now.
    pub fn any_available(&self) -> bool {
        let now = if self.passive.is_some() { now_ms() } else { 0 };
        (0..self.endpoints.len()).any(|i| self.available(i, now, None))
    }

    /// Next endpoint for a request from `client`, skipping `exclude` (a
    /// target that just failed to connect). `None` when no endpoint is
    /// available.
    pub fn pick(&self, client: IpAddr, exclude: Option<&EndpointAddr>) -> Option<Attempt> {
        let n = self.endpoints.len();
        if n == 0 {
            return None;
        }
        // The clock is read only when a breaker needs it.
        let now = if self.passive.is_some() { now_ms() } else { 0 };
        // Single-target round robin needs no shared atomic cursor update.
        if n == 1 && self.balancing == Balancing::RoundRobin {
            return self.try_admit(0, now, exclude);
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        // Round robin, the default, walks its schedule without allocating.
        if self.balancing == Balancing::RoundRobin {
            let m = self.schedule.len();
            if m.is_power_of_two() {
                let mask = m - 1;
                for k in 0..m {
                    let i = self.schedule[(start.wrapping_add(k)) & mask] as usize;
                    if let Some(att) = self.try_admit(i, now, exclude) {
                        return Some(att);
                    }
                }
                return None;
            }
            for k in 0..m {
                let i = self.schedule[(start.wrapping_add(k)) % m] as usize;
                if let Some(att) = self.try_admit(i, now, exclude) {
                    return Some(att);
                }
            }
            return None;
        }
        // Candidates in preference order; the first one whose breaker
        // admits the request wins (a trial slot can be taken between the
        // check and the admission).
        let order: Vec<usize> = match self.balancing {
            Balancing::RoundRobin | Balancing::LeastConnections => {
                let mut v: Vec<usize> = (0..n).map(|k| (start + k) % n).collect();
                // in_flight / weight, compared without division; the
                // stable sort keeps the rotation among ties.
                v.sort_by(|&a, &b| {
                    let (fa, fb) = (
                        self.endpoints[a].health.in_flight() as u128,
                        self.endpoints[b].health.in_flight() as u128,
                    );
                    (fa * u128::from(self.weights[b])).cmp(&(fb * u128::from(self.weights[a])))
                });
                v
            }
            Balancing::ConsistentHash => {
                let key = client_key(client);
                let mut scored: Vec<(f64, usize)> = (0..n)
                    .map(|i| (score(key, self.ids[i], self.weights[i]), i))
                    .collect();
                scored.sort_by(|a, b| b.0.total_cmp(&a.0));
                scored.into_iter().map(|(_, i)| i).collect()
            }
        };
        order
            .into_iter()
            .find_map(|i| self.try_admit(i, now, exclude))
    }

    /// Endpoint `i` for a visitor who was there before, when it may get a
    /// request.
    pub fn pick_kept(&self, i: usize, exclude: Option<&EndpointAddr>) -> Option<Attempt> {
        let now = if self.passive.is_some() { now_ms() } else { 0 };
        self.try_admit(i, now, exclude)
    }

    /// An attempt on endpoint `i` when it is available and its breaker
    /// admits the request.
    fn try_admit(&self, i: usize, now: u64, exclude: Option<&EndpointAddr>) -> Option<Attempt> {
        if !self.available(i, now, exclude) {
            return None;
        }
        let e = &self.endpoints[i];
        let trial = match self.passive {
            None => false,
            Some(_) => match e.health.admit(now) {
                Admission::No => return None,
                Admission::Yes => false,
                Admission::Trial => true,
            },
        };
        e.health.begin();
        Some(Attempt {
            address: e.address.clone(),
            idx: i as u32,
            has_authority: self.authorities[i].is_some(),
            health: e.health.clone(),
            passive: self.passive.clone(),
            trial,
            reported: false,
        })
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The client's address as a hash key; IPv6 clients by their /64, so a
/// client rotating its interface identifier stays on one target.
fn client_key(ip: IpAddr) -> u64 {
    // `::ffff:a.b.c.d` from a dual-stack listener is the IPv4 client.
    match ip.to_canonical() {
        IpAddr::V4(v4) => fnv(&v4.octets()),
        IpAddr::V6(v6) => fnv(&v6.octets()[..8]),
    }
}

/// SplitMix64 finalizer: spreads a combined key evenly over 64 bits.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Weighted rendezvous score: `-w / ln(u)` with `u` uniform in (0, 1)
/// from the key and the target, so each target wins a share of keys
/// proportional to its weight.
fn score(key: u64, id: u64, weight: u32) -> f64 {
    let h = mix(key ^ mix(id));
    // 53 random bits, shifted off 0 and 1.
    let u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
    -f64::from(weight) / u.ln()
}

/// Nginx-style smooth weighted round robin, unrolled into one full cycle
/// (length = sum of weights).
fn smooth_schedule(weights: &[i64]) -> Vec<u32> {
    let total: i64 = weights.iter().sum();
    let mut current = vec![0i64; weights.len()];
    let mut out = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    for _ in 0..total {
        let mut best = 0;
        for i in 0..weights.len() {
            current[i] += weights[i];
            if current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        out.push(u32::try_from(best).unwrap_or(u32::MAX));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    fn endpoints(n: usize) -> Vec<Endpoint> {
        (0..n)
            .map(|i| Endpoint {
                address: EndpointAddr::Tcp(SocketAddr::from((
                    [10, 0, 0, u8::try_from(i + 1).expect("small")],
                    80,
                ))),
                name: None,
                health: Arc::new(TargetHealth::new(true)),
            })
            .collect()
    }

    fn balancer(weights: &[u32]) -> Balancer {
        Balancer::new(
            endpoints(weights.len()),
            weights,
            Balancing::RoundRobin,
            None,
        )
    }

    fn index(b: &Balancer, a: &EndpointAddr) -> usize {
        b.endpoints()
            .iter()
            .position(|x| x.address == *a)
            .expect("known")
    }

    fn counts(b: &Balancer, rounds: usize) -> Vec<usize> {
        let mut c = vec![0; b.endpoints().len()];
        for _ in 0..rounds {
            let a = b.pick(CLIENT, None).expect("healthy");
            c[index(b, &a.address)] += 1;
        }
        c
    }

    #[test]
    fn weights_are_respected_and_interleaved() {
        assert_eq!(smooth_schedule(&[5, 1, 1]), vec![0, 0, 1, 0, 2, 0, 0]);
        let b = balancer(&[3, 1]);
        assert_eq!(counts(&b, 400), vec![300, 100]);
    }

    #[test]
    fn equal_weights_are_plain_round_robin() {
        let b = balancer(&[7, 7, 7]);
        assert_eq!(b.schedule, vec![0, 1, 2]);
        assert_eq!(counts(&b, 300), vec![100, 100, 100]);
    }

    #[test]
    fn unhealthy_and_excluded_targets_are_skipped() {
        let b = balancer(&[1, 1, 1]);
        b.endpoints()[1].health.set(false);
        let c = counts(&b, 100);
        assert_eq!(c[1], 0);
        let ex = b.endpoints()[0].address.clone();
        for _ in 0..10 {
            assert_eq!(
                b.pick(CLIENT, Some(&ex)).expect("one left").address,
                b.endpoints()[2].address.clone()
            );
        }
        b.endpoints()[0].health.set(false);
        b.endpoints()[2].health.set(false);
        assert!(b.pick(CLIENT, None).is_none());
    }

    #[test]
    fn least_connections_prefers_idle_targets_by_weight() {
        let b = Balancer::new(endpoints(3), &[1, 1, 2], Balancing::LeastConnections, None);
        // Held attempts keep their targets busy.
        let held: Vec<Attempt> = (0..4)
            .map(|_| b.pick(CLIENT, None).expect("pick"))
            .collect();
        let busy: Vec<usize> = (0..3)
            .map(|i| b.endpoints()[i].health.in_flight())
            .collect();
        assert_eq!(busy, vec![1, 1, 2], "load follows the weights");
        drop(held);
        assert!(b.endpoints().iter().all(|e| e.health.in_flight() == 0));
        // An idle target wins over busy ones.
        let a = b.pick(CLIENT, None).expect("pick");
        let c = b.pick(CLIENT, None).expect("pick");
        assert_ne!(a.address, c.address);
    }

    #[test]
    fn consistent_hash_is_sticky_and_moves_few_clients() {
        let b = Balancer::new(endpoints(4), &[1, 1, 1, 1], Balancing::ConsistentHash, None);
        let clients: Vec<IpAddr> = (0..2000u32)
            .map(|i| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)))
            .collect();
        let first: Vec<EndpointAddr> = clients
            .iter()
            .map(|c| b.pick(*c, None).expect("pick").address.clone())
            .collect();
        let again: Vec<EndpointAddr> = clients
            .iter()
            .map(|c| b.pick(*c, None).expect("pick").address.clone())
            .collect();
        assert_eq!(first, again, "sticky");
        let mut share = [0usize; 4];
        for a in &first {
            share[index(&b, a)] += 1;
        }
        assert!(share.iter().all(|&s| (350..650).contains(&s)), "{share:?}");
        // Target 3 goes away: only its clients move.
        b.endpoints()[3].health.set(false);
        let after: Vec<EndpointAddr> = clients
            .iter()
            .map(|c| b.pick(*c, None).expect("pick").address.clone())
            .collect();
        let gone = b.endpoints()[3].address.clone();
        for (x, y) in first.iter().zip(&after) {
            if *x != gone {
                assert_eq!(x, y, "a client of a remaining target moved");
            }
        }
    }

    #[test]
    fn the_breaker_ejects_then_lets_one_trial_through() {
        let passive = PassiveHealth {
            max_failures: 2,
            ejection_seconds: 1,
        };
        let b = Balancer::new(endpoints(2), &[1, 1], Balancing::RoundRobin, Some(passive));
        let bad = b.endpoints()[0].address.clone();
        let mut fails = 0;
        while fails < 2 {
            let mut a = b.pick(CLIENT, None).expect("pick");
            let ok = a.address != bad;
            a.report(ok);
            fails += usize::from(!ok);
        }
        assert!(b.endpoints()[0].health.is_ejected());
        for _ in 0..20 {
            assert_ne!(b.pick(CLIENT, None).expect("pick").address, bad);
        }
        // After the ejection: exactly one trial at a time.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let mut trial = None;
        for _ in 0..4 {
            let a = b.pick(CLIENT, None).expect("pick");
            if a.address == bad {
                assert!(trial.is_none(), "a second trial");
                trial = Some(a);
            }
        }
        let mut trial = trial.expect("a trial");
        // The trial fails: ejected again, for twice as long.
        trial.report(false);
        drop(trial);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for _ in 0..10 {
            assert_ne!(b.pick(CLIENT, None).expect("pick").address, bad, "2 s now");
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
        let mut closed = false;
        for _ in 0..4 {
            let mut a = b.pick(CLIENT, None).expect("pick");
            if a.address == bad {
                a.report(true);
                closed = true;
                break;
            }
        }
        assert!(closed && !b.endpoints()[0].health.is_ejected());
    }

    #[test]
    fn an_abandoned_trial_frees_the_slot() {
        let passive = PassiveHealth {
            max_failures: 1,
            ejection_seconds: 1,
        };
        let b = Balancer::new(endpoints(1), &[1], Balancing::RoundRobin, Some(passive));
        b.pick(CLIENT, None).expect("pick").report(false);
        assert!(b.pick(CLIENT, None).is_none(), "ejected");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        drop(b.pick(CLIENT, None).expect("trial"));
        assert!(b.pick(CLIENT, None).is_some(), "the slot is free again");
    }
}
