//! Target selection for an upstream.
//!
//! Round robin follows a smooth weighted order computed once when a
//! snapshot is compiled, and passes over a target that is clearly slower
//! than another one; least connections reads each target's in-flight
//! count; consistent hashing scores every target against the client
//! address (rendezvous hashing) and lets a target that has far more than
//! its part pass requests on. A target that joins or comes back starts with
//! a small share. None of them takes a lock or allocates on the request
//! path. Every pick goes through the target's active health and passive
//! breaker and returns an [`Attempt`] that keeps the in-flight count and
//! reports the outcome (docs/adr/G0019-balancing-without-settings.md).

use crate::endpoint::EndpointAddr;
use crate::health::{Admission, FULL_SHARE, Kind, MAX_EJECTION_MS, Recent, TargetHealth, now_ms};
use ployrix_gateway_config::{Balancing, HashBy, PassiveHealth};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// A target is passed over when it is this many times worse than another.
const CLEARLY_WORSE: f32 = 2.0;
/// Added to every time to an answer before two are compared: differences of
/// a few milliseconds are noise, not a reason to leave the order.
const NOISE_MS: f32 = 5.0;
/// Consistent hashing: below this many open requests a target keeps every
/// client of its own.
const HASH_LOAD_FROM: u32 = 64;
/// The longest ejection of the breaker that is on without being asked for.
const OWN_MAX_EJECTION_MS: u64 = 120_000;

#[derive(Debug)]
pub struct Endpoint {
    pub address: EndpointAddr,
    /// The target name the address was resolved from, if any.
    pub name: Option<Arc<str>>,
    pub health: Arc<TargetHealth>,
}

#[derive(Debug)]
pub struct Balancer {
    /// What `consistent_hash` goes by; `None`: the client's address.
    hash_by: Option<HashBy>,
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
    /// The breaker is the gateway's own, not one that was written: it never
    /// takes away the last target.
    own_breaker: bool,
    /// Targets are compared before the turn decides. Not with different
    /// weights: then the operator has said who gets which share.
    compares: bool,
}

/// The targets a request has been to, so that it goes to another one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tried {
    idx: [u32; Self::MOST],
    n: u8,
    /// How it ends may stay open ([`Tried::open_ended`]).
    open: bool,
}

impl Tried {
    /// More than any request makes attempts.
    pub const MOST: usize = 8;

    /// Those of a request that may stay without an outcome for as long as
    /// its client likes, whatever its target does: its body is still to
    /// come, or it asks for something that is not answered (UDP).
    pub fn open_ended() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    /// None yet, of an HTTP request.
    #[inline]
    pub fn of(bodyless: bool) -> Self {
        Self {
            open: !bodyless,
            ..Self::default()
        }
    }

    pub fn push(&mut self, attempt: &Attempt) {
        self.add(attempt.idx);
    }

    fn add(&mut self, idx: u32) {
        if let Some(slot) = self.idx.get_mut(usize::from(self.n)) {
            *slot = idx;
            self.n += 1;
        }
    }

    /// Forgets all but the last one: every target has been tried.
    pub fn only_last(&mut self) {
        if self.n > 1 {
            self.idx[0] = self.idx[usize::from(self.n) - 1];
            self.n = 1;
        }
    }

    pub fn several(&self) -> bool {
        self.n > 1
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    #[inline]
    fn has(&self, i: usize) -> bool {
        self.idx[..usize::from(self.n)]
            .iter()
            .any(|x| *x as usize == i)
    }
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
    longest_ejection: u64,
    kind: Kind,
    /// For a trial, when it went out ([`TargetHealth::admit`]).
    trial: u32,
    reported: bool,
    /// When it was picked, on [`now_ms`]'s clock; 0: nobody asks.
    began: u64,
    /// Its time to an answer is taken into the target's pace.
    measured: bool,
    /// It counts as waiting for its answer.
    waits: bool,
    /// Until its answer the time is not the target's alone
    /// ([`Tried::open_ended`]).
    open: bool,
}

impl Attempt {
    /// Whether `address` has a valid URI authority ([`EndpointAddr::authority`]).
    #[inline]
    pub fn has_authority(&self) -> bool {
        self.has_authority
    }

    /// Whether the health checks find the target well (they may not run).
    pub(crate) fn is_healthy(&self) -> bool {
        self.health.is_healthy()
    }

    /// The target's place among the balancer's endpoints.
    #[inline]
    pub fn index(&self) -> usize {
        self.idx as usize
    }

    /// `address` as a URI authority, cloned only when needed (HTTP/2 or `CONNECT`).
    #[inline]
    pub fn authority(&self, balancer: &Balancer) -> Option<http::uri::Authority> {
        balancer.authorities.get(self.idx as usize)?.clone()
    }

    /// Counts the answer the gateway sends in the target's place (502 or
    /// 504, when it failed).
    #[inline]
    pub fn count(&self, status: http::StatusCode) {
        self.health.count_response(status.as_u16());
    }

    /// The target's answer has begun. `body_sent`: for a request with a
    /// body, when all of it had been sent; until then the time was the
    /// client's.
    #[inline]
    pub fn answered(&mut self, status: http::StatusCode, body_sent: Sent) {
        self.count(status);
        if self.measured {
            let now = now_ms();
            let ms = match body_sent {
                Sent::NoBody => Some(now.saturating_sub(self.began)),
                Sent::At(t) => Some(u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)),
                Sent::NotYet => None,
            };
            self.answered_at(status, ms, now);
        }
    }

    fn answered_at(&mut self, status: http::StatusCode, ms: Option<u64>, now: u64) {
        if self.waits {
            self.waits = false;
            self.health.answered();
        }
        if status.is_server_error() {
            self.health.failed(now);
        } else {
            // (A quick 4xx says nothing about the target's speed.)
            let ms = ms.filter(|_| !status.is_client_error());
            self.health.answered_in(ms, now);
        }
    }

    /// Whether it is the one request let through after an ejection.
    #[inline]
    pub(crate) fn is_trial(&self) -> bool {
        self.kind == Kind::Trial
    }

    /// Who is to be told that a trial's body has been sent, and what.
    #[inline]
    pub(crate) fn trial_with_body(&self) -> Option<(Arc<TargetHealth>, u32)> {
        (self.is_trial() && self.open).then(|| (self.health.clone(), self.trial))
    }

    /// A relayed connection is there, which is all the answer there is.
    pub fn connected(&mut self) {
        if self.measured {
            let now = now_ms();
            let ms = now.saturating_sub(self.began);
            self.answered_at(http::StatusCode::OK, Some(ms), now);
        }
    }

    /// Reports whether the target answered (response headers arrived).
    #[inline]
    pub fn report(&mut self, ok: bool) {
        if self.passive.is_some() || (self.measured && !ok) {
            self.report_at(ok, now_ms());
        }
        self.reported = true;
    }

    fn report_at(&mut self, ok: bool, now: u64) {
        if let Some(p) = &self.passive {
            self.health
                .passive_result(ok, self.kind, p, self.longest_ejection, now);
        }
        if self.measured && !ok {
            self.health.failed(now);
        }
        self.reported = true;
    }

    /// The end of an attempt at `now`.
    fn over(&mut self, now: impl FnOnce() -> u64) {
        self.health.end(self.waits);
        if self.is_trial() && !self.reported {
            self.health.release_trial(self.trial);
        }
        // The client gave up before the answer: a target that hangs would
        // look as good as ever if that said nothing.
        if self.waits && !self.reported && !self.open {
            let now = now();
            self.health
                .no_answer_for(now.saturating_sub(self.began), now);
        }
    }
}

/// When a request's body had been sent ([`Attempt::answered`]).
#[derive(Debug, Clone, Copy)]
pub enum Sent {
    NoBody,
    At(Instant),
    /// The answer came before the end of the body.
    NotYet,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.over(now_ms);
    }
}

/// What decides a request's target where one thing does
/// (`consistent_hash`).
#[derive(Debug, Clone, Copy)]
pub enum HashKey {
    Client(IpAddr),
    /// The hash of what `hash_by` names.
    Named(u64),
}

impl From<IpAddr> for HashKey {
    fn from(client: IpAddr) -> Self {
        Self::Client(client)
    }
}

impl HashKey {
    fn hash(self) -> u64 {
        match self {
            Self::Client(ip) => client_key(ip),
            Self::Named(hash) => hash,
        }
    }
}

impl Balancer {
    /// `weights[i]` belongs to `endpoints[i]`. Weights must be at least 1;
    /// the config validation bounds their sum. Without a `passive` breaker
    /// several targets get the gateway's own.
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
        let several = endpoints.len() > 1;
        let own_breaker = passive.is_none() && several;
        Self {
            hash_by: None,
            authorities,
            schedule: if in_turn(balancing) {
                smooth_schedule(&w)
            } else {
                Vec::new()
            },
            compares: balancing == Balancing::RoundRobin && several && w.iter().all(|w| *w == 1),
            weights: weights.to_vec(),
            ids,
            endpoints,
            cursor: AtomicUsize::new(0),
            balancing,
            passive: if own_breaker {
                Some(PassiveHealth::default())
            } else {
                passive
            },
            own_breaker,
        }
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// As if a UDP client had been to the targets with `address`.
    pub(crate) fn tried(&self, address: &EndpointAddr) -> Tried {
        let mut out = Tried::open_ended();
        for (i, _) in (0_u32..)
            .zip(&self.endpoints)
            .filter(|(_, e)| e.address == *address)
        {
            out.add(i);
        }
        out
    }

    /// Whether endpoint `i` may get a request now (active health and the
    /// breaker), without making it the breaker's trial.
    #[inline]
    fn available(&self, i: usize, now: u64, tried: &Tried) -> bool {
        let h = &self.endpoints[i].health;
        h.is_healthy() && !tried.has(i) && (self.passive.is_none() || h.may_admit(now, tried.open))
    }

    /// Whether any endpoint is there now for a request like that of `tried`.
    /// Ejected ones are not, also when [`Balancer::pick`] would try them for
    /// want of others: a fallback upstream is better than those.
    pub fn any_available(&self, tried: &Tried) -> bool {
        // The clock is only read when a breaker has ejected something.
        let open = |e: &Endpoint| {
            e.health.is_healthy() && (self.passive.is_none() || !e.health.is_ejected())
        };
        self.endpoints.iter().any(open) || {
            let now = self.clock();
            (0..self.endpoints.len()).any(|i| self.available(i, now, tried))
        }
    }

    /// The time, when something here asks for it. A single target without a
    /// breaker of its own does not.
    #[inline]
    fn clock(&self) -> u64 {
        if self.passive.is_some() { now_ms() } else { 0 }
    }

    /// The balancer of an upstream with a `hash_by`.
    pub fn hashing_by(mut self, by: &HashBy) -> Self {
        self.hash_by = (*by != HashBy::Client).then(|| by.clone());
        self
    }

    /// What decides a request's target, for [`Balancer::pick`]. A request
    /// without what `hash_by` names goes by its client's address.
    #[inline]
    pub fn key(&self, client: IpAddr, headers: &http::HeaderMap, uri: &http::Uri) -> HashKey {
        match &self.hash_by {
            None => HashKey::Client(client),
            Some(by) => named_key(by, headers, uri).map_or(HashKey::Client(client), HashKey::Named),
        }
    }

    /// Next endpoint for a request (its client's address or its
    /// [`Balancer::key`]) that has been to `tried`. `None` when no endpoint
    /// is available.
    #[inline]
    pub fn pick(&self, key: impl Into<HashKey>, tried: &Tried) -> Option<Attempt> {
        self.pick_at(key.into(), tried, self.clock())
    }

    fn pick_at(&self, key: HashKey, tried: &Tried, now: u64) -> Option<Attempt> {
        let n = self.endpoints.len();
        // A single target needs no turn, and so no shared counter.
        if n <= 1 {
            return if n == 1 {
                self.try_admit(0, now, tried)
            } else {
                None
            };
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        match self.balancing {
            Balancing::RoundRobin | Balancing::StrictRoundRobin => self.turn(start, now, tried),
            Balancing::LeastConnections => self.least_busy(start, now, tried),
            Balancing::ConsistentHash => self.hashed(key.hash(), now, tried),
        }
        .and_then(|i| self.try_admit(i, now, tried))
        // Its breaker let another request's trial go first.
        .or_else(|| (0..n).find_map(|k| self.try_admit(start.wrapping_add(k) % n, now, tried)))
        .or_else(|| self.regardless(start, now, tried))
    }

    /// Endpoint `i` for a visitor who was there before, when it may get a
    /// request.
    pub fn pick_kept(&self, i: usize, tried: &Tried) -> Option<Attempt> {
        self.try_admit(i, self.clock(), tried)
    }

    /// A target although its breaker says no, because every one's does:
    /// whatever made them all fail may be over, and an error is certain
    /// otherwise. Only where the breaker was not asked for.
    #[cold]
    fn regardless(&self, start: usize, now: u64, tried: &Tried) -> Option<Attempt> {
        if !self.own_breaker {
            return None;
        }
        let n = self.endpoints.len();
        let i = (0..n)
            .map(|k| start.wrapping_add(k) % n)
            .find(|i| self.endpoints[*i].health.is_healthy() && !tried.has(*i))?;
        Some(self.attempt(i, (Kind::Regardless, 0), now, tried.open))
    }

    /// The target whose turn it is, or a better one.
    fn turn(&self, start: usize, now: u64, tried: &Tried) -> Option<usize> {
        let m = self.schedule.len();
        // (The usual two, four or eight targets need no division.)
        let at = |k: usize| {
            let k = start.wrapping_add(k);
            let k = if m.is_power_of_two() {
                k & (m - 1)
            } else {
                k % m
            };
            self.schedule[k] as usize
        };
        let i = (0..m).map(at).find(|i| self.available(*i, now, tried))?;
        let health = &self.endpoints[i].health;
        // The one request after an ejection goes to its target: that is how
        // it comes back.
        if self.passive.is_some() && health.is_ejected() {
            return Some(i);
        }
        let share = health.share(now);
        if share < FULL_SHARE
            && let Some(other) = self.instead_of_new(i, share, start, now, tried)
        {
            return Some(other);
        }
        if self.compares
            && let Some(other) = self.better_than(i, start, now, tried)
        {
            return Some(other);
        }
        Some(i)
    }

    /// Whether a request may be taken from another target's turn and given
    /// to `i`: it is there and not on trial.
    fn takes_more(&self, i: usize, now: u64, tried: &Tried) -> bool {
        self.available(i, now, tried)
            && !(self.passive.is_some() && self.endpoints[i].health.is_ejected())
    }

    /// The target that gets the turn of `i`, which has only `share` of its
    /// own yet. `None` when its turn is one it gets, or when the others are
    /// as new: then each has as much of a share as the others.
    #[cold]
    fn instead_of_new(
        &self,
        i: usize,
        share: u32,
        start: usize,
        now: u64,
        tried: &Tried,
    ) -> Option<usize> {
        let share_of = |o: usize| self.endpoints[o].health.share(now);
        let more = |o: &usize| share_of(*o) > share && self.takes_more(*o, now, tried);
        let most = self.others(i, start).filter(more).map(share_of).max()?;
        // Spread evenly over the turns, whatever their number.
        let part = ((mix(start as u64) >> 32) * u64::from(most)) >> 32;
        if part < u64::from(share) {
            return None;
        }
        self.others(i, start).find(more)
    }

    /// Another target that is clearly better off than `i`. One is looked
    /// at, a different one in every round: two are enough to keep away from
    /// a slow target, and no target gets all of what others miss.
    fn better_than(&self, i: usize, start: usize, now: u64, tried: &Tried) -> Option<usize> {
        let o = self
            .others(i, start)
            .find(|o| self.takes_more(*o, now, tried))?;
        let (h, other) = (&self.endpoints[i].health, &self.endpoints[o].health);
        let (own, theirs) = (h.faded(now), other.recent(now));
        // One that fails more than the other is worse, however quick or idle
        // it is.
        let (own_trouble, their_trouble) = (
            own.map_or(1.0, Recent::trouble),
            theirs.map_or(1.0, Recent::trouble),
        );
        if own_trouble > CLEARLY_WORSE * their_trouble {
            return Some(o);
        }
        // One that is much newer still starts slowly.
        if their_trouble > CLEARLY_WORSE * own_trouble || other.share(now) * 2 < h.share(now) {
            return None;
        }
        let (ms, other_ms) = match (own.and_then(Recent::speed), theirs.and_then(Recent::speed)) {
            (Some(own), Some(theirs)) => (own + NOISE_MS, theirs + NOISE_MS),
            // Nothing good is known of the other one (it is new, or answers
            // everything with 404 at once): it gets its own turns only.
            (Some(_), None) => return None,
            // Only what waits for an answer can be compared.
            (None, _) => (1.0, 1.0),
        };
        let cost = ms * (h.waiting() as f32 + 1.0);
        let other_cost = other_ms * (other.waiting() as f32 + 1.0);
        (cost > CLEARLY_WORSE * other_cost).then_some(o)
    }

    /// The other targets, from one that changes with every round of turns.
    fn others(&self, i: usize, start: usize) -> impl Iterator<Item = usize> {
        let n = self.endpoints.len();
        let first = start / n % (n - 1);
        (0..n - 1).map(move |k| (i + 1 + (first + k) % (n - 1)) % n)
    }

    /// The target with the fewest open requests for its weight, from the
    /// one whose turn it is among equals. A new one counts with the part of
    /// its weight that is its share: it would get every request until it is
    /// as busy as the others.
    fn least_busy(&self, start: usize, now: u64, tried: &Tried) -> Option<usize> {
        let n = self.endpoints.len();
        let mut best: Option<(usize, u128, u128)> = None;
        for i in (0..n).map(|k| start.wrapping_add(k) % n) {
            if !self.available(i, now, tried) {
                continue;
            }
            let h = &self.endpoints[i].health;
            let weight = u128::from(self.weights[i]) * u128::from(h.share(now));
            let load = u128::from(h.in_flight());
            // load / weight, compared without division.
            if best.is_none_or(|(_, l, w)| load * w < l * weight) {
                best = Some((i, load, weight));
            }
        }
        best.map(|(i, ..)| i)
    }

    /// The target of a key; the next one of the same key when that has far
    /// more than its part of what is open.
    fn hashed(&self, key: u64, now: u64, tried: &Tried) -> Option<usize> {
        let best = |skip: &dyn Fn(usize) -> bool| {
            let mut best: Option<(usize, f64)> = None;
            for i in 0..self.endpoints.len() {
                if !self.available(i, now, tried) || skip(i) {
                    continue;
                }
                let s = score(key, self.ids[i], self.weights[i]);
                if best.is_none_or(|(_, b)| s > b) {
                    best = Some((i, s));
                }
            }
            best.map(|(i, _)| i)
        };
        let own = best(&|_| false)?;
        if self.endpoints[own].health.in_flight() < HASH_LOAD_FROM {
            return Some(own);
        }
        let (mut open, mut weights) = (0u64, 0u64);
        for i in 0..self.endpoints.len() {
            if self.available(i, now, tried) {
                open += u64::from(self.endpoints[i].health.in_flight());
                weights += u64::from(self.weights[i]);
            }
        }
        // More than one and a half times its weight's part.
        let over = |i: usize| {
            let own = u64::from(self.endpoints[i].health.in_flight());
            own >= u64::from(HASH_LOAD_FROM)
                && 2 * own * weights > 3 * open * u64::from(self.weights[i])
        };
        if over(own) {
            best(&over).or(Some(own))
        } else {
            Some(own)
        }
    }

    /// An attempt on endpoint `i` when it is available and its breaker
    /// admits the request.
    fn try_admit(&self, i: usize, now: u64, tried: &Tried) -> Option<Attempt> {
        if !self.available(i, now, tried) {
            return None;
        }
        let kind = match self.passive {
            None => (Kind::Normal, 0),
            Some(_) => match self.endpoints[i].health.admit(now, tried.open) {
                Admission::No => return None,
                Admission::Yes => (Kind::Normal, 0),
                Admission::Trial(began) => (Kind::Trial, began),
            },
        };
        Some(self.attempt(i, kind, now, tried.open))
    }

    fn attempt(&self, i: usize, (kind, trial): (Kind, u32), now: u64, open: bool) -> Attempt {
        let e = &self.endpoints[i];
        e.health.begin(self.compares);
        Attempt {
            address: e.address.clone(),
            idx: i as u32,
            has_authority: self.authorities[i].is_some(),
            health: e.health.clone(),
            passive: self.passive.clone(),
            longest_ejection: if self.own_breaker {
                OWN_MAX_EJECTION_MS
            } else {
                MAX_EJECTION_MS
            },
            kind,
            trial,
            reported: false,
            began: now,
            measured: self.compares,
            waits: self.compares,
            open,
        }
    }
}

/// Whether targets take turns.
fn in_turn(b: Balancing) -> bool {
    matches!(b, Balancing::RoundRobin | Balancing::StrictRoundRobin)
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
fn named_key(by: &HashBy, headers: &http::HeaderMap, uri: &http::Uri) -> Option<u64> {
    let some = |v: &[u8]| (!v.is_empty()).then(|| fnv(v));
    match by {
        HashBy::Client => None,
        HashBy::Path => some(uri.path().as_bytes()),
        HashBy::Uri => some(uri.path_and_query()?.as_str().as_bytes()),
        HashBy::Header(name) => match headers.get(name.as_str()) {
            Some(v) => some(v.as_bytes()),
            // HTTP/2 and HTTP/3 have it in the address.
            None if name.eq_ignore_ascii_case("host") => some(uri.authority()?.as_str().as_bytes()),
            None => None,
        },
        HashBy::Cookie(name) => some(crate::sticky::cookie(headers, name)?),
        HashBy::Query(name) => uri.query()?.split('&').find_map(|pair| {
            let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
            let same = crate::router::decoded(n).eq(name.bytes());
            same.then(|| some(&crate::router::decoded(v).collect::<Vec<_>>()))?
        }),
    }
}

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
mod tests;
