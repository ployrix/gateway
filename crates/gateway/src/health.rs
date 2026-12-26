//! Active health checks.
//!
//! Health state lives per (upstream id, target address) and survives
//! configuration reloads, so a reload never makes a healthy target look
//! new. A target added to an upstream that has a health check starts
//! unhealthy; [`HealthRegistry::apply`] checks such targets once before the
//! new snapshot goes live, so a blue-green switch does not open a window
//! where the new target is known but not yet trusted.

use crate::client::connect_endpoint;
use crate::endpoint::EndpointAddr;
use crate::metrics::Metrics;
use crate::upstream_tls::{Purpose, UpstreamTls};
use http_body_util::{BodyExt, Empty};
use ployrix_gateway_config::{HealthCheck, PassiveHealth};
use std::collections::{HashMap, HashSet};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;
use tokio::task::JoinHandle;

/// How much of an answer a check looks through for `expect_body`.
const MAX_CHECK_BODY: usize = 64 * 1024;

/// The most characters kept of why a check failed.
const MAX_CHECK_ERROR: usize = 500;

#[repr(align(64))]
#[derive(Debug, Default)]
struct HotCounters {
    /// Two counts in one word, so that a request changes one word when it
    /// starts and when it ends. Low half: requests sent to the target whose
    /// response has not finished. High half: those of them still waiting
    /// for the answer to begin (only counted where targets are compared).
    load: AtomicU64,
    /// How the target has been answering, as [`Recent`] packs it; 0: nothing
    /// is known.
    recent: AtomicU64,
    /// Answers by status class (1xx to 5xx), including the 502 and 504 the
    /// gateway answers for this target when it fails. Kept while the target
    /// stays in the configuration, so a reader compares two readings.
    responses: [AtomicU64; 5],
}

/// One request in the high half of [`HotCounters::load`].
const WAITING: u64 = 1 << 32;

/// How a target has been answering over the last seconds.
///
/// What is new weighs as much as the time since the sample before it is of
/// [`FADES_MS`]. At most one sample in 16 ms is taken, which is plenty for
/// means over seconds and leaves the word alone on a busy gateway.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Recent {
    /// The time to an answer in milliseconds, 0 when none was measured. Its
    /// geometric mean: one page that takes a hundred times as long as the
    /// others does not make its target look slow, all pages taking twice as
    /// long do.
    ms: f32,
    /// How many times to an answer went into it, up to [`ENOUGH`].
    times: u8,
    /// The part of the answers that were failures, 0 to 1.
    failing: f32,
    /// When the last sample was taken, in steps of 16 ms.
    at: u32,
}

/// From this many times to an answer on they say how quick a target is. The
/// first answer says more about its cold caches, and is forgotten.
const ENOUGH: u8 = 3;
/// After this long a sample, or the memory of it, counts for a third.
const FADES_MS: f32 = 5_000.0;
/// The same for failures while they come in: sooner, visitors see them.
const FAILURES_RISE_MS: f32 = 1_000.0;
/// What is older than this says nothing about a target any more.
const KEPT_MS: u32 = 30_000;
/// How long a target that joined or came back takes to its full share.
const WARM_UP_MS: u64 = 30_000;
/// The share it begins with, in thousandths.
const WARM_UP_FROM: u64 = 100;
/// How long the one request let through after an ejection keeps others
/// back. Then another one goes out, for the first may have asked for a page
/// that takes long; and after it none for twice as long, and so on, for the
/// target may hang, and who is sent there waits for all of its timeout.
const TRIAL_MS: u32 = 1_000;
/// The whole share, in thousandths.
pub const FULL_SHARE: u32 = 1_000;

impl Recent {
    /// `at` has 24 bits in the packed word and comes round in three days.
    pub(crate) const STEPS: u32 = (1 << 24) - 1;

    /// `failing` as it is written down.
    const FAILING: u16 = (1 << 14) - 1;

    /// Four numbers in one word, so that they are read and changed as one.
    fn unpack(word: u64) -> Option<Self> {
        (word != 0).then(|| Self {
            ms: f32::from_bits(((word >> 40) as u32) << 8),
            times: (word >> 38) as u8 & 3,
            failing: f32::from((word >> 24) as u16 & Self::FAILING) / f32::from(Self::FAILING),
            at: word as u32 & Self::STEPS,
        })
    }

    fn pack(self) -> u64 {
        // (The last 8 of the 23 bits after the point make no difference.)
        (u64::from(self.ms.to_bits() >> 8) << 40)
            | (u64::from(self.times) << 38)
            | (u64::from((self.failing * f32::from(Self::FAILING)) as u16) << 24)
            | u64::from(self.at)
    }

    /// `now` in the steps of `at`; never 0, so a packed word is not 0.
    fn step(now: u64) -> u32 {
        ((now >> 4) as u32 & Self::STEPS).max(1)
    }

    /// Milliseconds from `at` to `step`; 0 when another thread's clock
    /// reading was a little later. (Not half of all steps: what is known of
    /// a target would come from now for a day and a half.)
    fn age(self, step: u32) -> u32 {
        const LATER: u32 = 10_000 / 16;
        let ahead = self.at.wrapping_sub(step) & Self::STEPS;
        if ahead <= LATER {
            0
        } else {
            (step.wrapping_sub(self.at) & Self::STEPS) * 16
        }
    }

    /// The time to an answer in milliseconds, when it is known.
    pub fn ms(self) -> Option<f32> {
        (self.ms > 0.0).then_some(self.ms)
    }

    /// The same, when enough answers came to compare targets by it.
    pub fn speed(self) -> Option<f32> {
        self.ms().filter(|_| self.times >= ENOUGH)
    }

    /// By how much failures make the target worse than its time says: 1
    /// without any, 2 with one in six, more than anything else with nothing
    /// but failures.
    pub fn trouble(self) -> f32 {
        if self.failing == 0.0 {
            return 1.0;
        }
        (1.0 - self.failing.min(0.97)).powi(-4)
    }
}

/// What is left of something after `age` milliseconds.
fn left(age: u32, fades: f32) -> f32 {
    (-(age as f32) / fades).exp()
}

/// Whether the trials in `word` ([`TargetHealth::trials`]) still keep others
/// back.
fn on_trial(word: u64, now: u64) -> bool {
    let began = word as u32;
    let wait = TRIAL_MS << (word >> 32).saturating_sub(1).min(6);
    began != 0 && (now as u32).wrapping_sub(began) < wait
}

/// The word after one more trial, which began at `began`.
fn one_more(word: u64, began: u32) -> u64 {
    (((word >> 32) + 1) << 32) | u64::from(began)
}

/// How an outcome is taken by the passive breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request admitted with the breaker closed.
    Normal,
    /// The one request let through after an ejection.
    Trial,
    /// Sent although the target is ejected, because every other one is too.
    Regardless,
}

/// The state of one target: active check result, requests in flight and
/// the passive breaker. Lives in the registry, so it survives reloads.
/// Read-mostly health/breaker fields are separated from per-request RMW
/// counters (`HotCounters`) onto distinct 64-byte cache lines.
#[repr(align(64))]
#[derive(Debug)]
pub struct TargetHealth {
    healthy: AtomicBool,
    /// The breaker's trials. Low half: when the last one went out, on
    /// [`now_ms`]'s clock without its upper half; 0: it is over. High half:
    /// how many are out.
    trials: AtomicU64,
    /// The last trial whose outcome its client may leave open, written in
    /// the same way. It keeps back only others like it: a flood of requests
    /// that never end must not keep a target away from everybody.
    open_trial: AtomicU64,
    successes: AtomicU32,
    failures: AtomicU32,
    /// Consecutive failed requests (passive health).
    passive_failures: AtomicU32,
    /// Ejections in a row, for the growing ejection time.
    ejections: AtomicU32,
    /// Millisecond (on [`now_ms`]'s clock) until which the target is
    /// ejected; 0 when the breaker is closed.
    ejected_until: AtomicU64,
    /// Millisecond since which the target gets a growing share; 0: it has
    /// its whole share.
    warming_since: AtomicU64,
    /// Why the last active check failed; `None` after one that passed.
    check_error: Mutex<Option<Box<str>>>,
    hot: HotCounters,
}

/// Milliseconds since the first call, never 0.
pub fn now_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let ms = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis();
    u64::try_from(ms).unwrap_or(u64::MAX).saturating_add(1)
}

/// Whether a request may go to a target, and if so whether it is the
/// half-open breaker's trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    No,
    Yes,
    /// With when it went out, for [`TargetHealth::release_trial`].
    Trial(u32),
}

/// The longest ejection of a `passive_health` that is written.
pub const MAX_EJECTION_MS: u64 = 3_600_000;

impl TargetHealth {
    pub fn new(healthy: bool) -> Self {
        Self {
            healthy: AtomicBool::new(healthy),
            trials: AtomicU64::new(0),
            open_trial: AtomicU64::new(0),
            successes: AtomicU32::new(0),
            failures: AtomicU32::new(0),
            passive_failures: AtomicU32::new(0),
            ejections: AtomicU32::new(0),
            ejected_until: AtomicU64::new(0),
            warming_since: AtomicU64::new(0),
            check_error: Mutex::new(None),
            hot: HotCounters::default(),
        }
    }

    /// Counts one answer with `status` (100 to 599) for this target.
    #[inline]
    pub fn count_response(&self, status: u16) {
        let class = usize::from(status / 100).clamp(1, 5) - 1;
        self.hot.responses[class].fetch_add(1, Ordering::Relaxed);
    }

    /// Answers so far by status class, 1xx first.
    pub fn responses(&self) -> [u64; 5] {
        std::array::from_fn(|i| self.hot.responses[i].load(Ordering::Relaxed))
    }

    /// Requests whose response has not finished.
    #[inline]
    pub fn in_flight(&self) -> u32 {
        self.hot.load.load(Ordering::Relaxed) as u32
    }

    /// Requests that wait for the answer to begin.
    #[inline]
    pub fn waiting(&self) -> u32 {
        (self.hot.load.load(Ordering::Relaxed) >> 32) as u32
    }

    /// A request goes out; `waits` counts it as waiting for its answer too.
    #[inline]
    pub fn begin(&self, waits: bool) {
        let n = if waits { WAITING + 1 } else { 1 };
        self.hot.load.fetch_add(n, Ordering::Relaxed);
    }

    /// Its answer has begun.
    #[inline]
    pub fn answered(&self) {
        self.hot.load.fetch_sub(WAITING, Ordering::Relaxed);
    }

    /// It is over; `waits` when its answer never began.
    #[inline]
    pub fn end(&self, waits: bool) {
        let n = if waits { WAITING + 1 } else { 1 };
        self.hot.load.fetch_sub(n, Ordering::Relaxed);
    }

    /// The target answered, after `ms` where that says something about it.
    #[inline]
    pub fn answered_in(&self, ms: Option<u64>, now: u64) {
        self.sample(ms, false, now);
    }

    /// A request failed, or was answered with an error. How quickly does not
    /// matter: a broken target must not look like the fastest one.
    #[inline]
    pub fn failed(&self, now: u64) {
        self.sample(None, true, now);
    }

    /// A request was given up by its client after `ms` without an answer:
    /// the target takes at least that long. When its speed is known, that is
    /// news if it is more than what is left of it by now ([`Self::faded`]).
    /// Until then only a wait that people notice says anything.
    pub fn no_answer_for(&self, ms: u64, now: u64) {
        let known = self.faded(now);
        let least = match known.and_then(Recent::speed) {
            Some(speed) if ms as f32 > speed => ms,
            None if ms > 100 => match self.recent(now) {
                Some(k) if k.times > 1 => ms.max(k.ms as u64),
                _ => ms,
            },
            _ => return,
        };
        self.sample(Some(least), false, now);
    }

    #[inline]
    fn sample(&self, ms: Option<u64>, failed: bool, now: u64) {
        let word = self.hot.recent.load(Ordering::Relaxed);
        let step = Recent::step(now);
        let before = Recent::unpack(word);
        // An answer without a time says that the target does not fail. Of one
        // that does not it says nothing, and what is known must get old, or a
        // target that was slow once stays so as long as somebody asks for
        // pages that are not there.
        if ms.is_none() && !failed && before.is_none_or(|b| b.failing < 0.02) {
            return;
        }
        // (Under load nearly every answer ends here.)
        if before.is_none_or(|b| b.age(step) > 0) {
            self.take(before, word, step, ms, failed);
        }
    }

    fn take(&self, before: Option<Recent>, word: u64, step: u32, ms: Option<u64>, failed: bool) {
        // From one millisecond, the clock's step.
        let ms = ms.map_or(0.0, |ms| (ms as f32).max(1.0));
        let part = if failed { 1.0 } else { 0.0 };
        let next = match before {
            Some(b) if b.age(step) < KEPT_MS => {
                let age = b.age(step);
                let old = left(age, FADES_MS);
                let fades = if failed { FAILURES_RISE_MS } else { FADES_MS };
                let old_part = left(age, fades);
                Recent {
                    ms: match (b.times > 1, ms > 0.0) {
                        (true, true) => {
                            let least = if b.times < ENOUGH { 0.5 } else { 0.0 };
                            b.ms * (ms / b.ms).powf((1.0 - old).max(least))
                        }
                        (false, true) => ms,
                        (_, false) => b.ms,
                    },
                    times: (b.times + u8::from(ms > 0.0)).min(ENOUGH),
                    failing: b.failing * old_part + part * (1.0 - old_part),
                    at: step,
                }
            }
            _ => Recent {
                ms,
                times: u8::from(ms > 0.0),
                failing: part,
                at: step,
            },
        };
        // Lost to another request's sample: that one is as good.
        let _ = self.hot.recent.compare_exchange(
            word,
            next.pack(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// How the target has been answering; `None` when it is not known.
    #[inline]
    pub fn recent(&self, now: u64) -> Option<Recent> {
        let r = Recent::unpack(self.hot.recent.load(Ordering::Relaxed))?;
        (r.age(Recent::step(now)) < KEPT_MS).then_some(r)
    }

    /// The same, better for every moment nothing was asked of the target: a
    /// slow or failing one is asked again in the end, and its recovery is
    /// seen.
    #[inline]
    pub fn faded(&self, now: u64) -> Option<Recent> {
        let r = self.recent(now)?;
        let age = r.age(Recent::step(now));
        // (Too short to matter, and the usual case under load.)
        if age <= 64 {
            return Some(r);
        }
        let left = left(age, FADES_MS);
        Some(Recent {
            ms: r.ms * left,
            failing: r.failing * left,
            ..r
        })
    }

    /// The target joined or came back: what was measured before is void,
    /// and its share grows from a tenth.
    pub fn start_slowly(&self, now: u64) {
        self.hot.recent.store(0, Ordering::Relaxed);
        self.warming_since.store(now.max(1), Ordering::Relaxed);
    }

    /// It has its whole share: there is no older target that could take what
    /// it does not get.
    fn start_at_once(&self) {
        self.warming_since.store(0, Ordering::Relaxed);
    }

    /// The part of its share the target gets now, in thousandths.
    #[inline]
    pub fn share(&self, now: u64) -> u32 {
        let since = self.warming_since.load(Ordering::Relaxed);
        if since == 0 {
            return FULL_SHARE;
        }
        let age = now.saturating_sub(since);
        if age >= WARM_UP_MS {
            // (Unless it began anew this moment.)
            let _ =
                self.warming_since
                    .compare_exchange(since, 0, Ordering::Relaxed, Ordering::Relaxed);
            return FULL_SHARE;
        }
        let whole = u64::from(FULL_SHARE);
        (WARM_UP_FROM + (whole - WARM_UP_FROM) * age / WARM_UP_MS) as u32
    }

    /// Whether the passive breaker ejected the target (now or until a trial
    /// succeeds).
    pub fn is_ejected(&self) -> bool {
        self.ejected_until.load(Ordering::Acquire) != 0
    }

    /// Whether the breaker lets a request through at `now`, without making
    /// it a trial. `open`: how it ends may stay open for as long as its
    /// client likes.
    pub fn may_admit(&self, now: u64, open: bool) -> bool {
        let until = self.ejected_until.load(Ordering::Acquire);
        until == 0 || self.next_trial(until, now, open).is_some()
    }

    /// What the breaker says to a request: `Yes` when it is closed, `Trial`
    /// for the one let through after an ejection, `No` otherwise.
    pub fn admit(&self, now: u64, open: bool) -> Admission {
        let until = self.ejected_until.load(Ordering::Acquire);
        if until == 0 {
            return Admission::Yes;
        }
        match self.next_trial(until, now, open) {
            Some((place, was, is))
                if place
                    .compare_exchange(was, is, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok() =>
            {
                Admission::Trial(is as u32)
            }
            _ => Admission::No,
        }
    }

    /// The trial a request could be at `now`, after an ejection until
    /// `until`: where it is written, what is there and what will be.
    #[cold]
    fn next_trial(&self, until: u64, now: u64, open: bool) -> Option<(&AtomicU64, u64, u64)> {
        let out = self.trials.load(Ordering::Acquire);
        if now < until || on_trial(out, now) {
            return None;
        }
        let begins = (now as u32).max(1);
        if !open {
            return Some((&self.trials, out, one_more(out, begins)));
        }
        // Only where no other request came for a while, and one at a time.
        let last = self.open_trial.load(Ordering::Acquire);
        let waits = now < until.saturating_add(TRIAL_MS.into()) || on_trial(last, now);
        (!waits).then(|| (&self.open_trial, last, one_more(0, begins)))
    }

    /// The target has everything of the trial that went out at `began`: how
    /// it ends is up to the target now, as with any other.
    pub(crate) fn has_all_of_trial(&self, began: u32, now: u64) {
        let out = self.trials.load(Ordering::Acquire);
        if self.is_ejected() && !on_trial(out, now) {
            let _ = self.trials.compare_exchange(
                out,
                one_more(out, began),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    /// The trial that went out at `began` ended without an outcome (its
    /// client went away): as if it had not been sent.
    pub fn release_trial(&self, began: u32) {
        for place in [&self.trials, &self.open_trial] {
            let word = place.load(Ordering::Acquire);
            // (Not when a later one is out.)
            if word as u32 == began {
                let others = (word >> 32).saturating_sub(1) << 32;
                let _ = place.compare_exchange(word, others, Ordering::AcqRel, Ordering::Relaxed);
            }
        }
    }

    /// None of the trials keeps anybody back.
    fn end_trials(&self) {
        self.trials.store(0, Ordering::Release);
        self.open_trial.store(0, Ordering::Release);
    }

    /// Records a request's outcome for the passive breaker. `longest` is the
    /// most milliseconds an ejection takes, however often it is repeated.
    pub fn passive_result(
        &self,
        ok: bool,
        kind: Kind,
        cfg: &PassiveHealth,
        longest: u64,
        now: u64,
    ) {
        let until = self.ejected_until.load(Ordering::Acquire);
        // A trial that took so long that another one was let through, which
        // failed: that is the later word.
        if kind == Kind::Trial && now < until {
            return;
        }
        if ok {
            // (Mostly 0 already: a read leaves the cache line shared.)
            if self.passive_failures.load(Ordering::Relaxed) != 0 {
                self.passive_failures.store(0, Ordering::Relaxed);
            }
            // Only a request sent after the ejection closes the breaker: one
            // admitted before it proves nothing about the target now.
            if kind != Kind::Normal && until != 0 {
                self.ejections.store(0, Ordering::Relaxed);
                self.start_slowly(now);
                self.ejected_until.store(0, Ordering::Release);
                self.end_trials();
            }
            return;
        }
        let eject = match kind {
            Kind::Trial if until != 0 => true,
            // It is ejected already, and stays so for as long as it was.
            Kind::Regardless => false,
            // (Also a trial after another one closed the breaker.)
            Kind::Normal | Kind::Trial => {
                let n = self
                    .passive_failures
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                n >= cfg.max_failures && until == 0
            }
        };
        if eject {
            self.passive_failures.store(0, Ordering::Relaxed);
            let n = self.ejections.fetch_add(1, Ordering::Relaxed).min(6);
            let ms = cfg
                .ejection_seconds
                .saturating_mul(1000)
                .saturating_mul(1 << n)
                .min(longest);
            self.ejected_until
                .store(now.saturating_add(ms), Ordering::Release);
            self.end_trials();
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    pub fn set(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }

    /// Why the last active check failed, if it did.
    pub fn check_error(&self) -> Option<String> {
        self.check_error
            .lock()
            .ok()
            .and_then(|e| e.as_deref().map(str::to_owned))
    }

    fn set_check_error(&self, why: Option<String>) {
        if let Ok(mut e) = self.check_error.lock() {
            *e = why.map(String::into_boxed_str);
        }
    }

    /// Records one check result; returns `Some(new_state)` on a transition.
    fn record(&self, ok: bool, check: &HealthCheck) -> Option<bool> {
        if ok {
            self.failures.store(0, Ordering::Relaxed);
            let n = self
                .successes
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            if !self.is_healthy() && n >= check.healthy_threshold {
                self.start_slowly(now_ms());
                self.set(true);
                return Some(true);
            }
        } else {
            self.successes.store(0, Ordering::Relaxed);
            let n = self
                .failures
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            if self.is_healthy() && n >= check.unhealthy_threshold {
                self.set(false);
                return Some(false);
            }
        }
        None
    }
}

pub type Key = (Arc<str>, EndpointAddr);

/// How a target is checked: not at all, or with these settings, over this
/// TLS client when it is an `https://` one.
#[derive(Debug, Clone, Default)]
pub struct Checked {
    pub check: Option<HealthCheck>,
    pub(crate) tls: Option<Arc<UpstreamTls>>,
}

impl PartialEq for Checked {
    fn eq(&self, other: &Self) -> bool {
        let tls = |c: &Self| c.tls.as_ref().map(Arc::as_ptr);
        self.check == other.check && tls(self) == tls(other)
    }
}

#[derive(Debug)]
struct Entry {
    health: Arc<TargetHealth>,
    checked: Checked,
    task: Option<JoinHandle<()>>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Owns the health state and the checker tasks. Only the control path
/// (config apply) touches it; requests read the shared `TargetHealth`.
#[derive(Debug)]
pub struct HealthRegistry {
    entries: HashMap<Key, Entry>,
    metrics: Arc<Metrics>,
}

impl HealthRegistry {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            entries: HashMap::new(),
            metrics,
        }
    }

    /// Checker tasks running now (one per target with an active check).
    pub fn checker_tasks(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.task.as_ref().is_some_and(|t| !t.is_finished()))
            .count()
    }

    /// Targets known now, and how many of them are unhealthy.
    pub fn target_counts(&self) -> (usize, usize) {
        let unhealthy = self
            .entries
            .values()
            .filter(|e| !e.health.is_healthy())
            .count();
        (self.entries.len(), unhealthy)
    }

    /// Brings checker tasks in line with `wanted` (every concrete target and
    /// its upstream's check) and returns the health handle of every target.
    /// New targets with a check are probed once (in parallel, each bounded
    /// by its timeout) before this returns.
    pub async fn apply(
        &mut self,
        wanted: HashMap<Key, Checked>,
    ) -> HashMap<Key, Arc<TargetHealth>> {
        for key in self.entries.keys() {
            if !wanted.contains_key(key) {
                self.metrics.forget_target(&key.0, &key.1);
            }
        }
        self.entries.retain(|key, _| wanted.contains_key(key));
        // Upstreams some target of which stays: new ones start slowly there.
        let running: HashSet<Arc<str>> = self.entries.keys().map(|k| k.0.clone()).collect();
        let mut first_checks = Vec::new();
        for (key, checked) in wanted {
            match self.entries.get_mut(&key) {
                Some(entry) if entry.checked == checked => {}
                Some(entry) => {
                    // Check settings changed: keep the state, restart the task.
                    if let Some(t) = entry.task.take() {
                        t.abort();
                    }
                    if checked.check.is_none() {
                        if !entry.health.is_healthy() {
                            entry.health.start_slowly(now_ms());
                        }
                        entry.health.set(true);
                        entry.health.set_check_error(None);
                    }
                    let health = entry.health.clone();
                    entry.task = spawn_checker(&self.metrics, key, health, &checked);
                    entry.checked = checked;
                }
                None => {
                    let health = Arc::new(TargetHealth::new(checked.check.is_none()));
                    if running.contains(&key.0) {
                        health.start_slowly(now_ms());
                    }
                    if checked.check.is_some() {
                        first_checks.push((key.clone(), health.clone(), checked.clone()));
                    }
                    self.entries.insert(
                        key,
                        Entry {
                            health,
                            checked,
                            task: None,
                        },
                    );
                }
            }
        }

        let probes = first_checks.iter().map(|(key, health, checked)| {
            let (key, health, checked) = (key.clone(), health.clone(), checked.clone());
            let running = running.contains(&key.0);
            async move {
                let Some(check) = &checked.check else { return };
                match probe(&key.1, check, checked.tls.as_deref()).await {
                    // One pass admits a new target only when the threshold
                    // is 1; otherwise the task finishes the count.
                    Ok(()) => {
                        let _ = health.record(true, check);
                        if !running {
                            health.start_at_once();
                        }
                    }
                    // It has no requests from the start. Said here: later
                    // checks only tell of a change, and there may be none.
                    Err(why) => {
                        warn_unhealthy(&key, check, &why);
                        health.set_check_error(Some(why));
                    }
                }
            }
        });
        join_all(probes).await;
        for (key, health, checked) in first_checks {
            let task = spawn_checker(&self.metrics, key.clone(), health, &checked);
            if let Some(e) = self.entries.get_mut(&key) {
                e.task = task;
            }
        }
        for (key, entry) in &self.entries {
            self.metrics
                .set_target_health(&key.0, &key.1, entry.health.is_healthy());
        }
        self.entries
            .iter()
            .map(|(k, e)| (k.clone(), e.health.clone()))
            .collect()
    }
}

/// The task that checks a target; `None` for one that is not checked.
fn spawn_checker(
    metrics: &Arc<Metrics>,
    key: Key,
    health: Arc<TargetHealth>,
    checked: &Checked,
) -> Option<JoinHandle<()>> {
    let check = checked.check.clone()?;
    let tls = checked.tls.clone();
    let metrics = metrics.clone();
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(check.interval_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let result = probe(&key.1, &check, tls.as_deref()).await;
            let state = health.record(result.is_ok(), &check);
            let why = result.err();
            if let Some(state) = state {
                metrics.set_target_health(&key.0, &key.1, state);
                if state {
                    tracing::info!(upstream = %key.0, target = %key.1, "target is healthy");
                } else {
                    warn_unhealthy(&key, &check, why.as_deref().unwrap_or_default());
                }
            }
            health.set_check_error(why);
        }
    }))
}

/// Says in the log which target gets no requests, what its check asked for
/// and why that was not good: its visitors only see a 503.
fn warn_unhealthy(key: &Key, check: &HealthCheck, why: &str) {
    tracing::warn!(
        upstream = %key.0,
        target = %key.1,
        check = %check.path,
        error = why,
        "target is unhealthy"
    );
}

/// One check of `addr` on a connection of its own; an error says why it
/// failed.
async fn probe(
    addr: &EndpointAddr,
    check: &HealthCheck,
    tls: Option<&UpstreamTls>,
) -> Result<(), String> {
    let timeout = Duration::from_millis(check.timeout_ms);
    match tokio::time::timeout(timeout, ask(addr, check, tls)).await {
        Ok(answer) => answer.map_err(clipped),
        Err(_) => Err(format!("no answer in {} ms", check.timeout_ms)),
    }
}

/// `why`, cut to what a log line and the panel take: a certificate names
/// itself in it, with as many names as it has.
fn clipped(mut why: String) -> String {
    if let Some((end, _)) = why.char_indices().nth(MAX_CHECK_ERROR) {
        why.truncate(end);
        why.push('…');
    }
    why
}

async fn ask(
    addr: &EndpointAddr,
    check: &HealthCheck,
    tls: Option<&UpstreamTls>,
) -> Result<(), String> {
    // A check port replaces a target's port; a Unix socket has none
    // (validation refuses the combination).
    let addr = &match check.port {
        Some(port) => addr.at_port(port),
        None => addr.clone(),
    };
    let host = match (&check.host, addr) {
        (Some(h), _) => h.clone(),
        (None, EndpointAddr::Unix(_)) => "localhost".to_owned(),
        (None, _) => addr
            .authority()
            .map(|a| a.to_string())
            .ok_or("no host name to ask for")?,
    };
    let req = http::Request::get(check.path.as_str())
        .header(http::header::HOST, host)
        .header(http::header::USER_AGENT, "ployrix-gateway-health")
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| e.to_string())?;
    // The caller's timeout is the shorter one or as long.
    let timeout = Duration::from_millis(check.timeout_ms);
    let io = connect_endpoint(addr, timeout, tls, Purpose::Checks)
        .await
        .map_err(|e| e.to_string())?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io))
        .await
        .map_err(|e| e.to_string())?;
    // Driven here and not by a task: dropped with this future, a target
    // that never answers leaves nothing behind.
    let mut conn = pin!(conn);
    let mut answer = pin!(async move {
        let answer = send.send_request(req).await.map_err(|e| with_cause(&e))?;
        judge(check, answer).await
    });
    let mut closed = false;
    std::future::poll_fn(|cx| {
        if let Poll::Ready(r) = answer.as_mut().poll(cx) {
            return Poll::Ready(r);
        }
        if !closed && conn.as_mut().poll(cx).is_ready() {
            closed = true;
            // What it brought before it ended is there now.
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

/// Whether an answer is a healthy target's.
async fn judge(
    check: &HealthCheck,
    answer: http::Response<hyper::body::Incoming>,
) -> Result<(), String> {
    let status = answer.status();
    let good = match &check.expect_status {
        Some(wanted) => wanted.contains(status.as_u16()),
        None => status.is_success() || status.is_redirection(),
    };
    if !good {
        return Err(format!("answered {}", status.as_u16()));
    }
    let Some(text) = check.expect_body.as_deref().map(str::as_bytes) else {
        return Ok(());
    };
    let mut body = answer.into_body();
    let mut read: Vec<u8> = Vec::new();
    while read.len() < MAX_CHECK_BODY
        && let Some(frame) = body.frame().await
    {
        let frame = frame.map_err(|e| with_cause(&e))?;
        let Some(piece) = frame.data_ref() else {
            continue;
        };
        // It may have begun at the end of the piece before.
        let from = read.len().saturating_sub(text.len());
        read.extend_from_slice(&piece[..piece.len().min(MAX_CHECK_BODY - read.len())]);
        if read[from..].windows(text.len()).any(|w| w == text) {
            return Ok(());
        }
    }
    Err(format!(
        "answered {} without the text in expect_body",
        status.as_u16()
    ))
}

/// `e` and the first thing behind it, which says more.
fn with_cause(e: &dyn std::error::Error) -> String {
    match e.source() {
        Some(cause) => format!("{e}: {cause}"),
        None => e.to_string(),
    }
}

/// Minimal join of futures without pulling in `futures`.
async fn join_all<F: std::future::Future<Output = ()> + Send + 'static>(
    futs: impl Iterator<Item = F>,
) {
    let handles: Vec<_> = futs.map(tokio::spawn).collect();
    for h in handles {
        let _ = h.await;
    }
}
