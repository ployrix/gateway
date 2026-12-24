//! Rate limits and quotas counted over several gateways (ADR G0020).
//!
//! The panel that manages the gateways asks each about once a second what
//! it counted and tells it what the others did (`POST /shared-usage`).
//! Requests never wait for that: they are decided on what is known here.
//! While no panel asks, every gateway counts alone.
//!
//! Quotas are totals per calendar window
//! ([`QuotaStore`](crate::api_gateway::quota::QuotaStore)). Rate limits
//! are flows: what the others let through in the last second is counted
//! here evenly over the next one ([`Coming`]), so a client below its limit
//! never meets a full bucket because a second's worth arrived at once, and
//! over time no more passes everywhere together than the limit allows.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(feature = "api-gateway")]
use ployrix_gateway_config::shared_usage::MAX_ENTRIES;
use ployrix_gateway_config::shared_usage::{Answer, Ask, LetThrough};

/// Without a message for this long a gateway counts its rate limits alone
/// again, and what it let through meanwhile is not told any more: it is
/// too old to say anything about now.
pub(crate) const ALONE_AFTER: Duration = Duration::from_secs(5);
/// The most gateways a panel manages, and one: what the others together
/// may have let through is bounded by it.
const MOST_GATEWAYS: u64 = 65;

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Requests other gateways let through that are still to be counted here:
/// `debt` nanoseconds of the bucket, evenly from `from` to `until` (limiter
/// clock).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Coming {
    from: u64,
    until: u64,
    debt: u64,
}

impl Coming {
    /// Counts what is due by `now` into the bucket `tat`.
    pub(crate) fn settle(&mut self, tat: &mut u64, now: u64) {
        let now = now.max(self.from);
        let due = if now >= self.until {
            self.debt
        } else {
            let part = u128::from(self.debt) * u128::from(now - self.from)
                / u128::from(self.until - self.from);
            u64::try_from(part).unwrap_or(self.debt)
        };
        if due > 0 {
            *tat = (*tat).max(self.from).saturating_add(due);
            self.debt -= due;
        }
        self.from = now;
    }

    /// Everything was counted.
    pub(crate) fn over(&self) -> bool {
        self.debt == 0
    }

    /// `n` more requests of `interval` nanoseconds each, over the time
    /// `over` from `now` on.
    pub(crate) fn more(
        prior: Option<&Self>,
        n: u32,
        interval: u64,
        tolerance: u64,
        now: u64,
        over: u64,
    ) -> Self {
        let left = prior.map_or(0, |c| c.debt);
        // No more than every other gateway can have let through.
        let most = tolerance.saturating_add(over).saturating_mul(MOST_GATEWAYS);
        Self {
            from: now,
            until: now.saturating_add(over.max(1)),
            debt: left
                .saturating_add(interval.saturating_mul(n.into()))
                .min(most),
        }
    }
}

/// What a limiter's keys are called in a message.
pub(crate) trait LimitKey: Hash + Eq + Clone {
    fn parse(s: &str) -> Option<Self>;
    fn text(&self) -> String;
}

impl LimitKey for IpAddr {
    fn parse(s: &str) -> Option<Self> {
        s.parse().ok()
    }
    fn text(&self) -> String {
        self.to_string()
    }
}

impl LimitKey for Arc<str> {
    fn parse(s: &str) -> Option<Self> {
        Some(s.into())
    }
    fn text(&self) -> String {
        self.to_string()
    }
}

/// The part of a limiter that other gateways are told, and tell.
#[derive(Debug)]
pub(crate) struct Share<K> {
    /// Let through here since the last exchange.
    spent: HashMap<K, u32>,
    coming: HashMap<K, Coming>,
}

impl<K> Default for Share<K> {
    fn default() -> Self {
        Self {
            spent: HashMap::new(),
            coming: HashMap::new(),
        }
    }
}

/// One exchange, as a limiter sees it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Exchange {
    /// On the limiter clock.
    pub now: u64,
    /// The time the others' requests were let through in.
    pub over: u64,
    /// The exchange before was a moment ago.
    pub fresh: bool,
}

impl<K: LimitKey> Share<K> {
    /// Before a request of `key` is decided on the bucket `tat`.
    pub(crate) fn settle(&mut self, key: &K, tat: &mut u64, now: u64) {
        if let Some(c) = self.coming.get_mut(key) {
            c.settle(tat, now);
            if c.over() {
                self.coming.remove(key);
            }
        }
    }

    /// A request of `key` was let through.
    pub(crate) fn spend(&mut self, key: &K, most: usize) {
        if let Some(n) = self.spent.get_mut(key) {
            *n = n.saturating_add(1);
        } else if self.spent.len() < most {
            self.spent.insert(key.clone(), 1);
        }
    }

    /// Counts everything due by now into the buckets, those of keys that
    /// have none here yet included (at most `most` in all): what comes
    /// next is spread from now on.
    pub(crate) fn settle_all(&mut self, buckets: &mut HashMap<K, u64>, now: u64, most: usize) {
        self.coming.retain(|key, c| {
            if let Some(tat) = buckets.get_mut(key) {
                c.settle(tat, now);
            } else {
                let mut tat = 0;
                c.settle(&mut tat, now);
                // An empty bucket need not be kept.
                if tat > now && buckets.len() < most {
                    buckets.insert(key.clone(), tat);
                }
            }
            !c.over()
        });
    }

    /// Takes in what the others let through and gives, into `out` (up to
    /// `max` entries there), what was let through here. `true`: more is
    /// left. Comes after [`Share::settle_all`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exchange(
        &mut self,
        name: &str,
        incoming: &[(&str, u32)],
        interval: u64,
        tolerance: u64,
        most: usize,
        x: Exchange,
        out: &mut Vec<LetThrough>,
        max: usize,
    ) -> bool {
        for (key, n) in incoming {
            let Some(key) = K::parse(key) else { continue };
            let prior = self.coming.get(&key);
            if prior.is_none() && self.coming.len() >= most {
                continue;
            }
            let c = Coming::more(prior, *n, interval, tolerance, x.now, x.over);
            self.coming.insert(key, c);
        }
        if !x.fresh {
            self.spent.clear();
        }
        let room = max.saturating_sub(out.len());
        if self.spent.len() <= room {
            out.extend(
                self.spent
                    .drain()
                    .map(|(k, n)| LetThrough(name.to_owned(), k.text(), n)),
            );
            if self.spent.capacity() > 1_024 {
                self.spent.shrink_to(1_024);
            }
            return false;
        }
        let some: Vec<K> = self.spent.keys().take(room).cloned().collect();
        for k in some {
            if let Some(n) = self.spent.remove(&k) {
                out.push(LetThrough(name.to_owned(), k.text(), n));
            }
        }
        true
    }
}

/// This process's side of the exchange.
#[derive(Debug)]
pub struct SharedUsage {
    /// Names this process: another one counts from zero.
    run: String,
    last: Mutex<Option<Last>>,
}

#[derive(Debug)]
struct Last {
    panel: String,
    at: Instant,
}

impl Default for SharedUsage {
    fn default() -> Self {
        use ring::rand::SecureRandom as _;
        let mut b = [0u8; 16];
        // Only ever compared with other runs of this gateway: the clock
        // tells them apart as well.
        if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            b = t.to_be_bytes();
        }
        Self {
            run: b.iter().map(|b| format!("{b:02x}")).collect(),
            last: Mutex::new(None),
        }
    }
}

impl SharedUsage {
    /// How long ago a panel asked last; `None`: never.
    pub fn since(&self) -> Option<Duration> {
        let last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        last.as_ref().map(|l| l.at.elapsed())
    }

    /// One exchange. `limits`: takes the rate limits' part in and gives
    /// ours, as [`Share::exchange`].
    pub(crate) fn answer(
        &self,
        ask: &Ask,
        #[cfg(feature = "api-gateway")] quotas: &crate::api_gateway::quota::QuotaStore,
        limits: impl FnOnce(&Incoming<'_>, Exchange, &mut Vec<LetThrough>) -> bool,
    ) -> Answer {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let known = last.as_ref().is_some_and(|l| l.panel == ask.panel);
        let fresh = known && last.as_ref().is_some_and(|l| l.at.elapsed() < ALONE_AFTER);
        let at = Instant::now();
        let mut out = Answer {
            run: self.run.clone(),
            ..Answer::default()
        };
        #[cfg(feature = "api-gateway")]
        {
            let now = crate::api_gateway::now_unix();
            if !known {
                quotas.report_all_again();
            }
            quotas.take_in(&ask.quotas, now);
            (out.quotas, out.more) = quotas.report(MAX_ENTRIES, now);
        }
        let mut incoming = Incoming::new();
        for LetThrough(limiter, key, n) in &ask.rates {
            incoming
                .entry(limiter.as_str())
                .or_default()
                .push((key.as_str(), *n));
        }
        let x = Exchange {
            now: crate::middleware::limiter_clock(at),
            over: nanos(Duration::from_millis(ask.over_ms.into()))
                .clamp(100_000_000, nanos(ALONE_AFTER)),
            fresh,
        };
        out.more |= limits(&incoming, x, &mut out.rates);
        *last = Some(Last {
            panel: ask.panel.clone(),
            at,
        });
        out
    }
}

/// What others let through, by limiter.
pub(crate) type Incoming<'a> = HashMap<&'a str, Vec<(&'a str, u32)>>;

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    #[test]
    fn what_comes_is_counted_evenly() {
        // 50 requests of 10 ms each over a second.
        let mut c = Coming::more(None, 50, 10_000_000, S, 10 * S, S);
        let mut tat = 0;
        c.settle(&mut tat, 10 * S + S / 2);
        assert_eq!(tat, 10 * S + S / 4);
        c.settle(&mut tat, 10 * S + S / 2);
        assert_eq!(tat, 10 * S + S / 4, "the same moment counts once");
        c.settle(&mut tat, 12 * S);
        // What came before had drained by the time the rest is due.
        assert_eq!((tat, c.debt), (10 * S + S * 3 / 4, 0));
        // A bucket that is fuller stays so, and grows by it.
        let mut c = Coming::more(None, 1, S, S, 10 * S, S);
        let mut tat = 15 * S;
        c.settle(&mut tat, 11 * S);
        assert_eq!(tat, 16 * S);
        // Before its time (another request read the clock earlier).
        let mut c = Coming::more(None, 1, S, S, 10 * S, S);
        c.settle(&mut tat, 9 * S);
        assert_eq!((tat, c.debt), (16 * S, S));
    }

    #[test]
    fn a_message_cannot_shut_a_key_out_for_long() {
        let c = Coming::more(None, u32::MAX, 60 * S, 5 * 60 * S, 0, S);
        assert_eq!(c.debt, 65 * (5 * 60 * S + S));
        let mut s = Share::<IpAddr>::default();
        let (a, b) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
        s.coming.insert(a, Coming::more(None, 4, S, 5 * S, 0, S));
        s.coming
            .insert(b, Coming::more(None, 1, S / 2, 5 * S, 0, S));
        let mut buckets = HashMap::new();
        s.settle_all(&mut buckets, S / 2, 10);
        assert_eq!((buckets.get(&a), s.coming.len()), (Some(&(2 * S)), 2));
        s.settle_all(&mut buckets, S, 10);
        // The key below its limit left nothing behind.
        assert_eq!((buckets.get(&a), buckets.len()), (Some(&(4 * S)), 1));
        assert!(s.coming.is_empty());
    }

    #[test]
    fn what_was_let_through_is_told_in_parts_and_once() {
        let mut s = Share::<IpAddr>::default();
        for i in 0..7u8 {
            s.spend(&IpAddr::from([192, 0, 2, i % 5]), 4);
        }
        // Four keys fit; the fifth is counted by nobody else.
        assert_eq!(s.spent.values().sum::<u32>(), 6);
        let x = Exchange {
            now: 0,
            over: S,
            fresh: true,
        };
        let mut out = Vec::new();
        assert!(s.exchange("r", &[], 1, 1, 4, x, &mut out, 3));
        assert_eq!(out.len(), 3);
        assert!(!s.exchange("r", &[], 1, 1, 4, x, &mut out, 10));
        assert_eq!(out.iter().map(|l| l.2).sum::<u32>(), 6);
        assert!(!s.exchange("r", &[("nonsense", 3)], 1, 1, 4, x, &mut out, 10));
        assert_eq!((out.len(), s.coming.len()), (4, 0));
        // After a silence old requests are not told.
        s.spend(&IpAddr::from([192, 0, 2, 1]), 4);
        let late = Exchange { fresh: false, ..x };
        assert!(!s.exchange("r", &[], 1, 1, 4, late, &mut out, 10));
        assert_eq!(out.len(), 4);
    }
}
