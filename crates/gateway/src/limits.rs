//! Per-client limits and the request body guard.

use crate::client::BoxError;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::time::Sleep;

/// The key clients are counted by: an IPv4 address or an IPv6 /64.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 => v4,
    }
}

const SHARDS: usize = 16;

/// Counts what each client holds open (connections or requests). Entries
/// exist only while a client holds something, so the table is bounded by
/// the connection and request limits.
#[derive(Debug, Default)]
pub struct ClientCounter {
    shards: [Mutex<HashMap<IpAddr, u32>>; SHARDS],
}

impl ClientCounter {
    fn shard(&self, key: IpAddr) -> &Mutex<HashMap<IpAddr, u32>> {
        let h = match key {
            IpAddr::V4(v) => u32::from(v) as usize,
            IpAddr::V6(v) => (u128::from(v) >> 64) as usize,
        };
        &self.shards[(h ^ (h >> 7)) % SHARDS]
    }

    /// Takes one slot for `ip` unless it already holds `limit` (0: no
    /// limit, nothing is counted).
    pub fn acquire(self: &Arc<Self>, ip: IpAddr, limit: u32) -> Result<Option<Slot>, OverLimit> {
        self.acquire_many(ip, 1, limit)
    }

    /// [`Self::acquire`] for something that counts `units` times.
    pub fn acquire_many(
        self: &Arc<Self>,
        ip: IpAddr,
        units: u32,
        limit: u32,
    ) -> Result<Option<Slot>, OverLimit> {
        if limit == 0 {
            return Ok(None);
        }
        let key = client_key(ip);
        let mut m = self
            .shard(key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = m.entry(key).or_insert(0);
        if n.saturating_add(units) > limit {
            if *n == 0 {
                m.remove(&key);
            }
            return Err(OverLimit);
        }
        *n += units;
        Ok(Some(Slot {
            table: self.clone(),
            key,
            units,
        }))
    }

    /// How many clients hold something (for tests and status).
    pub fn clients(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().map_or(0, |m| m.len()))
            .sum()
    }
}

/// The client already holds as many as its limit allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverLimit;

/// One counted connection or request; released on drop.
#[derive(Debug)]
pub struct Slot {
    table: Arc<ClientCounter>,
    key: IpAddr,
    units: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self
            .table
            .shard(self.key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(self.units);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// Where a request body stands, shared with the code waiting for the
/// upstream's response.
#[derive(Debug, Default)]
pub struct BodyState {
    state: AtomicU8,
    /// Milliseconds after `started` when the body ended.
    done_ms: AtomicU64,
    /// Milliseconds after `started` of the last piece of the body.
    progress_ms: AtomicU64,
    started: Option<Instant>,
    /// The target the request is a trial for, and when that went out.
    trial: std::sync::OnceLock<(Arc<crate::health::TargetHealth>, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyEnd {
    Sending,
    Done,
    TooLarge,
    TooSlow,
    ClientError,
}

impl BodyEnd {
    /// The body went over a limit or broke off.
    pub fn is_the_clients_fault(self) -> bool {
        matches!(self, Self::TooLarge | Self::TooSlow | Self::ClientError)
    }
}

impl BodyState {
    pub fn new() -> Self {
        Self {
            started: Some(Instant::now()),
            ..Self::default()
        }
    }

    pub fn get(&self) -> BodyEnd {
        match self.state.load(Ordering::Acquire) {
            1 => BodyEnd::Done,
            2 => BodyEnd::TooLarge,
            3 => BodyEnd::TooSlow,
            4 => BodyEnd::ClientError,
            _ => BodyEnd::Sending,
        }
    }

    /// The request is a trial of its target ([`Attempt::trial_with_body`]):
    /// that learns when it has all of the body.
    ///
    /// [`Attempt::trial_with_body`]: crate::balancer::Attempt
    pub(crate) fn on_trial(&self, trial: (Arc<crate::health::TargetHealth>, u32)) {
        // (Set already: an earlier target could not be reached.)
        let _ = self.trial.set(trial);
    }

    /// When the body ended, if it did.
    pub fn done_at(&self) -> Option<Instant> {
        (self.get() == BodyEnd::Done).then(|| {
            self.started.unwrap_or_else(Instant::now)
                + Duration::from_millis(self.done_ms.load(Ordering::Acquire))
        })
    }

    fn elapsed_ms(&self) -> u64 {
        self.started.map_or(0, |s| {
            u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX)
        })
    }

    /// The time without progress counts from here.
    pub(crate) fn progressed(&self) {
        self.progress_ms.store(self.elapsed_ms(), Ordering::Release);
    }

    /// How long since the last piece of the body (or its start).
    pub fn since_progress(&self) -> Duration {
        Duration::from_millis(
            self.elapsed_ms()
                .saturating_sub(self.progress_ms.load(Ordering::Acquire)),
        )
    }

    fn set(&self, end: BodyEnd) {
        if end == BodyEnd::Done {
            let ms = self.started.map_or(0, |s| {
                u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX)
            });
            self.done_ms.store(ms, Ordering::Release);
            if let Some((target, began)) = self.trial.get() {
                target.has_all_of_trial(*began, crate::health::now_ms());
            }
        }
        let v = match end {
            BodyEnd::Sending => 0,
            BodyEnd::Done => 1,
            BodyEnd::TooLarge => 2,
            BodyEnd::TooSlow => 3,
            BodyEnd::ClientError => 4,
        };
        self.state.store(v, Ordering::Release);
    }
}

/// When (after the body started) the body fails if nothing more arrives:
/// the earlier of `idle` after the last data and the moment the average
/// rate falls below the minimum.
fn body_deadline(last: Duration, seen: u64, limits: &BodyLimits) -> Duration {
    let idle = (last + limits.idle).min(limits.total);
    if limits.min_rate == 0 {
        return idle;
    }
    let covered = Duration::from_secs_f64(seen as f64 / limits.min_rate as f64);
    idle.min(covered.max(RATE_GRACE))
}

/// How long a slow body gets before its rate is checked.
const RATE_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
pub struct BodyLimits {
    pub max_bytes: u64,
    pub idle: Duration,
    /// Bytes per second; 0: no rate check.
    pub min_rate: u64,
    /// Longest the whole body may take.
    pub total: Duration,
}

/// The client's request body as sent upstream: bounded in size, and ended
/// with an error when the client stalls (no data for `idle`) or trickles
/// (below `min_rate` on average after a grace period).
#[derive(Debug)]
pub struct GuardedBody {
    inner: crate::client::InBody,
    limits: BodyLimits,
    seen: u64,
    started: tokio::time::Instant,
    last: tokio::time::Instant,
    /// Somebody reads it. Until then a queue or a target that is not
    /// reached takes the time, not the client.
    begun: bool,
    sleep: Pin<Box<Sleep>>,
    state: Arc<BodyState>,
    finished: bool,
}

impl GuardedBody {
    pub fn new(inner: crate::client::InBody, limits: BodyLimits, state: Arc<BodyState>) -> Self {
        let now = tokio::time::Instant::now();
        let mut b = Self {
            inner,
            limits,
            seen: 0,
            started: now,
            last: now,
            begun: false,
            sleep: Box::pin(tokio::time::sleep_until(now)),
            state,
            finished: false,
        };
        let d = b.deadline();
        b.sleep.as_mut().reset(d);
        b
    }

    /// The earlier of the idle deadline and the moment the average rate
    /// would fall below the minimum.
    fn deadline(&self) -> tokio::time::Instant {
        self.started + body_deadline(self.last - self.started, self.seen, &self.limits)
    }

    fn fail(
        &mut self,
        end: BodyEnd,
        why: &'static str,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.finished = true;
        self.state.set(end);
        Poll::Ready(Some(Err(why.into())))
    }
}

impl http_body::Body for GuardedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        if !self.begun {
            self.begun = true;
            let now = tokio::time::Instant::now();
            (self.started, self.last) = (now, now);
            self.state.progressed();
            let d = self.deadline();
            self.sleep.as_mut().reset(d);
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    self.seen = self.seen.saturating_add(d.len() as u64);
                    if self.seen > self.limits.max_bytes {
                        return self.fail(BodyEnd::TooLarge, "request body over the limit");
                    }
                }
                self.last = tokio::time::Instant::now();
                self.state.progressed();
                let d = self.deadline();
                self.sleep.as_mut().reset(d);
                // Who reads it stops here, without asking for the end.
                if (self.inner.is_end_stream() || self.inner.size_hint().exact() == Some(0))
                    && self.state.get() == BodyEnd::Sending
                {
                    self.state.set(BodyEnd::Done);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.finished = true;
                self.state.set(BodyEnd::ClientError);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.finished = true;
                if self.state.get() == BodyEnd::Sending {
                    self.state.set(BodyEnd::Done);
                }
                Poll::Ready(None)
            }
            Poll::Pending => match self.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => self.fail(BodyEnd::TooSlow, "request body too slow"),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_deadlines_follow_idle_time_and_average_rate() {
        let l = BodyLimits {
            max_bytes: u64::MAX,
            idle: Duration::from_secs(30),
            min_rate: 1_000,
            total: Duration::from_secs(600),
        };
        let s = Duration::from_secs;
        // Nothing sent: the grace period.
        assert_eq!(body_deadline(s(0), 0, &l), s(10));
        // 20 kB covers 20 s at 1 kB/s.
        assert_eq!(body_deadline(s(5), 20_000, &l), s(20));
        // Plenty sent: the idle timeout decides.
        assert_eq!(body_deadline(s(5), 1_000_000, &l), s(35));
        let no_rate = BodyLimits { min_rate: 0, ..l };
        assert_eq!(body_deadline(s(5), 0, &no_rate), s(35));
        // The total limit caps everything.
        let short = BodyLimits {
            total: s(12),
            ..no_rate
        };
        assert_eq!(body_deadline(s(5), 0, &short), s(12));
        assert_eq!(
            body_deadline(s(5), 1_000_000, &BodyLimits { total: s(12), ..l }),
            s(12)
        );
    }

    #[test]
    fn clients_are_counted_per_address_and_per_64() {
        let t = Arc::new(ClientCounter::default());
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        let c: IpAddr = "198.51.100.7".parse().unwrap();
        let s1 = t.acquire(a, 2).unwrap();
        let s2 = t.acquire(b, 2).unwrap();
        assert!(t.acquire(a, 2).is_err(), "the same /64");
        let s3 = t.acquire(c, 2).unwrap();
        assert!(
            t.acquire("::ffff:198.51.100.7".parse().unwrap(), 1)
                .is_err()
        );
        assert_eq!(t.clients(), 2);
        drop((s1, s2, s3));
        assert_eq!(t.clients(), 0, "released entries are removed");
        assert!(t.acquire(a, 0).unwrap().is_none(), "0 counts nothing");
        assert_eq!(t.clients(), 0);
        // Several at once, all or nothing.
        let s4 = t.acquire_many(c, 5, 8).unwrap();
        assert!(t.acquire_many(c, 4, 8).is_err());
        let s5 = t.acquire_many(c, 3, 8).unwrap();
        assert!(t.acquire(c, 8).is_err());
        drop(s4);
        assert!(t.acquire_many(c, 5, 8).is_ok());
        drop(s5);
        assert_eq!(t.clients(), 0);
    }
}
