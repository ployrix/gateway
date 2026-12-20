//! Request quotas per consumer, per API key and per route override, over
//! calendar windows in UTC (the current minute, hour, day and month).
//!
//! Counters live in a table shared by every document (they survive a
//! configuration change), with two budgets: [`MAX_COUNTERS`] for
//! configured subjects (consumers, keys, and route quotas of configured
//! consumers) and [`MAX_OPEN_COUNTERS`] for route quotas of callers that
//! are no consumer (identity-provider subjects, tokens without one), which
//! anyone holding a token of the provider can multiply. A flood of the
//! latter therefore never takes room from consumers. When a budget is full
//! even after idle counters are swept, a new subject is counted in its
//! route's shared overflow counter against the same limits: requests are
//! refused rather than let through uncounted (fail closed, as the keyed
//! rate limiter does). A counter is idle when every window it is limited
//! in has passed.
//!
//! The day and month windows are saved to the state directory now and
//! then (written to a temporary file, synced, renamed), so a restart does
//! not reset a monthly quota; at most one flush interval of counts is lost
//! on a crash. Overflow counters are not saved.
//!
//! Enforcement is local to this gateway: in a cluster every node counts
//! its own requests (cluster-wide counters are ADR G0010's).

use http::header::HeaderValue;
use ployrix_gateway_config::Quota;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Counters kept for configured subjects (consumers, keys, and route
/// quotas of configured consumers).
pub const MAX_COUNTERS: usize = 200_000;
/// Counters kept for route quotas of callers that are no consumer.
pub const MAX_OPEN_COUNTERS: usize = 100_000;
/// Routes' overflow counters kept.
const MAX_OVERFLOW: usize = 4_096;
/// Largest state file read.
const MAX_STATE_BYTES: u64 = 32 * 1024 * 1024;
/// The state file in the state directory.
pub const STATE_FILE: &str = "api-quotas.json";
const SHARDS: usize = 16;

/// Window names, in order (also the `RateLimit` policy names).
pub const WINDOWS: [&str; 4] = ["minute", "hour", "day", "month"];

/// Days since 1970-01-01 → (year, month 1-12, day 1-31) (H. Hinnant's
/// `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// (year, month 1-12, day) → days since 1970-01-01 (`days_from_civil`).
fn days(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The window `w` (index into [`WINDOWS`]) that contains `now`: (start,
/// end) in Unix seconds.
pub fn window(w: usize, now: u64) -> (u64, u64) {
    match w {
        0 => {
            let s = now - now % 60;
            (s, s + 60)
        }
        1 => {
            let s = now - now % 3_600;
            (s, s + 3_600)
        }
        2 => {
            let s = now - now % 86_400;
            (s, s + 86_400)
        }
        _ => {
            let today = i64::try_from(now / 86_400).unwrap_or(0);
            let (y, m, _) = civil(today);
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            let start = u64::try_from(days(y, m, 1)).unwrap_or(0) * 86_400;
            let end = u64::try_from(days(ny, nm, 1)).unwrap_or(0) * 86_400;
            (start, end)
        }
    }
}

/// A quota as limits per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits(pub [Option<u64>; 4]);

impl From<&Quota> for Limits {
    fn from(q: &Quota) -> Self {
        Self(q.limits())
    }
}

impl Limits {
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}

/// Where a subject stands after a request was counted or refused.
#[derive(Debug, Clone, Copy)]
pub struct Usage {
    pub limits: Limits,
    /// Requests counted in each window (the refused one not included).
    pub used: [u64; 4],
    pub now: u64,
}

impl Usage {
    /// (window, remaining, seconds until it resets) of the limited window
    /// with the fewest requests left.
    pub fn tightest(&self) -> Option<(usize, u64, u64)> {
        (0..4)
            .filter_map(|w| {
                let limit = self.limits.0[w]?;
                let (_, end) = window(w, self.now);
                Some((
                    w,
                    limit.saturating_sub(self.used[w]),
                    end.saturating_sub(self.now),
                ))
            })
            .min_by_key(|(_, left, reset)| (*left, std::cmp::Reverse(*reset)))
    }

    /// `RateLimit-Policy` and `RateLimit` (draft-ietf-httpapi-ratelimit-
    /// headers): every limited window as a policy, the tightest one's
    /// remaining requests and reset.
    pub fn headers(&self) -> Option<(HeaderValue, HeaderValue)> {
        let (w, left, reset) = self.tightest()?;
        let policies: Vec<String> = (0..4)
            .filter_map(|i| {
                let q = self.limits.0[i]?;
                let (s, e) = window(i, self.now);
                Some(format!("\"{}\";q={q};w={}", WINDOWS[i], e - s))
            })
            .collect();
        let policy = HeaderValue::try_from(policies.join(", ")).ok()?;
        let current =
            HeaderValue::try_from(format!("\"{}\";r={left};t={reset}", WINDOWS[w])).ok()?;
        Some((policy, current))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Counter {
    starts: [u64; 4],
    counts: [u64; 4],
    /// The windows a quota has limited this counter in (bit `w`).
    limited: u8,
}

impl Counter {
    /// Moves every window to the one that contains `now`.
    fn roll(&mut self, now: u64) {
        for w in 0..4 {
            let (s, _) = window(w, now);
            if self.starts[w] != s {
                self.starts[w] = s;
                self.counts[w] = 0;
            }
        }
    }

    /// Nothing left to enforce: every window it is limited in has passed
    /// or holds no request (counts of windows no quota limits do not keep
    /// a counter).
    fn idle(&self, now: u64) -> bool {
        (0..4).all(|w| {
            self.limited & (1 << w) == 0
                || self.starts[w] != window(w, now).0
                || self.counts[w] == 0
        })
    }

    /// Counts one request against `limits`, or refuses it (nothing
    /// counted).
    fn charge(&mut self, limits: &Limits, now: u64) -> Result<Usage, Usage> {
        self.roll(now);
        for w in 0..4 {
            if limits.0[w].is_some() {
                self.limited |= 1 << w;
            }
        }
        let usage = Usage {
            limits: *limits,
            used: self.counts,
            now,
        };
        if (0..4).any(|w| limits.0[w].is_some_and(|l| self.counts[w] >= l)) {
            return Err(usage);
        }
        for n in &mut self.counts {
            *n = n.saturating_add(1);
        }
        Ok(Usage {
            used: self.counts,
            ..usage
        })
    }

    fn uncharge(&mut self, now: u64) {
        self.roll(now);
        for n in &mut self.counts {
            *n = n.saturating_sub(1);
        }
    }
}

type Shard = HashMap<Box<str>, Counter>;

/// Which budget a subject is counted in: configured (0) or open (1). Route
/// subjects are `r:<route>\0<caller>`; a caller that is a consumer is its
/// id, which cannot contain `:`, every other caller is namespaced
/// (`oauth:<provider>:<sub>`, ...).
fn class(subject: &str) -> usize {
    subject
        .strip_prefix("r:")
        .and_then(|r| r.split_once('\0'))
        .map_or(0, |(_, who)| usize::from(who.contains(':')))
}

/// The overflow counter a subject falls back to: its route's, or one per
/// kind for consumers and keys.
fn overflow_key(subject: &str) -> &str {
    match subject.split_once('\0') {
        Some((route, _)) => route,
        None => subject.get(..2).unwrap_or(subject),
    }
}

/// The counters of every subject.
#[derive(Debug)]
pub struct QuotaStore {
    shards: Box<[Mutex<Shard>]>,
    hasher: std::collections::hash_map::RandomState,
    /// Counters per budget (see [`class`]).
    entries: [AtomicUsize; 2],
    /// Routes' shared counters for subjects that found no room.
    overflow: Mutex<Shard>,
    dirty: AtomicBool,
    full_logged: AtomicBool,
    /// When a full table was last swept (Unix seconds): at most every ten
    /// seconds, so a full table does not make every request scan it.
    last_sweep: std::sync::atomic::AtomicU64,
}

impl Default for QuotaStore {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            hasher: std::collections::hash_map::RandomState::new(),
            entries: [AtomicUsize::new(0), AtomicUsize::new(0)],
            overflow: Mutex::default(),
            dirty: AtomicBool::new(false),
            full_logged: AtomicBool::new(false),
            last_sweep: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// What the state file holds per subject: the day and month windows.
#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    s: String,
    day: [u64; 2],
    month: [u64; 2],
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedFile {
    version: u32,
    counters: Vec<Saved>,
}

impl QuotaStore {
    fn shard(&self, subject: &str) -> std::sync::MutexGuard<'_, Shard> {
        let i = usize::try_from(self.hasher.hash_one(subject) % SHARDS as u64).unwrap_or(0);
        self.shards[i].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Counts one request of `subject` against `limits`, or refuses it
    /// (nothing counted) when a limited window is used up. A new subject
    /// whose budget is full even after idle counters are dropped is
    /// counted in its route's overflow counter (see the module comment).
    pub fn take(&self, subject: &str, limits: &Limits, now: u64) -> Result<Usage, Usage> {
        let class = class(subject);
        let max = [MAX_COUNTERS, MAX_OPEN_COUNTERS][class];
        if self.entries[class].load(Ordering::Relaxed) >= max
            && now.saturating_sub(self.last_sweep.load(Ordering::Relaxed)) >= 10
            && !self.shard(subject).contains_key(subject)
        {
            self.sweep(now);
        }
        let mut shard = self.shard(subject);
        if !shard.contains_key(subject) {
            if self.entries[class].load(Ordering::Relaxed) >= max {
                drop(shard);
                if !self.full_logged.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "API quota table is full; requests of new subjects are counted in their route's shared overflow counter"
                    );
                }
                return self.take_overflow(overflow_key(subject), limits, now);
            }
            shard.insert(subject.into(), Counter::default());
            self.entries[class].fetch_add(1, Ordering::Relaxed);
        }
        let Some(c) = shard.get_mut(subject) else {
            return Err(Usage {
                limits: *limits,
                used: [0; 4],
                now,
            });
        };
        let result = c.charge(limits, now);
        if result.is_ok() && (limits.0[2].is_some() || limits.0[3].is_some()) {
            self.dirty.store(true, Ordering::Relaxed);
        }
        result
    }

    /// Drops idle counters (at most every ten seconds).
    fn sweep(&self, now: u64) {
        self.last_sweep.store(now, Ordering::Relaxed);
        for shard in &*self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let mut dropped = [0usize; 2];
            shard.retain(|k, c| {
                let keep = !c.idle(now);
                if !keep {
                    dropped[class(k)] += 1;
                }
                keep
            });
            for (n, d) in self.entries.iter().zip(dropped) {
                n.fetch_sub(d, Ordering::Relaxed);
            }
        }
    }

    /// Counts in the shared overflow counter `key`; refused when even the
    /// overflow table has no room (fail closed).
    fn take_overflow(&self, key: &str, limits: &Limits, now: u64) -> Result<Usage, Usage> {
        let mut o = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
        if !o.contains_key(key) {
            if o.len() >= MAX_OVERFLOW {
                o.retain(|_, c| !c.idle(now));
            }
            if o.len() >= MAX_OVERFLOW {
                return Err(Usage {
                    limits: *limits,
                    used: limits.0.map(|l| l.unwrap_or(0)),
                    now,
                });
            }
            o.insert(key.into(), Counter::default());
        }
        match o.get_mut(key) {
            Some(c) => c.charge(limits, now),
            None => Err(Usage {
                limits: *limits,
                used: [0; 4],
                now,
            }),
        }
    }

    /// Takes back one request counted by [`QuotaStore::take`] (another
    /// quota of the same request refused it): from the subject's counter,
    /// or from the overflow counter it was counted in.
    pub fn give_back(&self, subject: &str, now: u64) {
        if let Some(c) = self.shard(subject).get_mut(subject) {
            c.uncharge(now);
            return;
        }
        if let Some(c) = self
            .overflow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(overflow_key(subject))
        {
            c.uncharge(now);
        }
    }

    /// Requests counted for `subject` in each current window.
    pub fn used(&self, subject: &str, now: u64) -> [u64; 4] {
        self.shard(subject).get_mut(subject).map_or([0; 4], |c| {
            c.roll(now);
            c.counts
        })
    }

    pub fn len(&self) -> usize {
        self.entries.iter().map(|n| n.load(Ordering::Relaxed)).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads a state file written by [`QuotaStore::save`]: only counters
    /// of the current day and month are taken. A missing file is no
    /// counter; an unreadable one is logged and ignored.
    pub fn load(&self, dir: &Path, now: u64) {
        let path = dir.join(STATE_FILE);
        let read = || -> Result<Option<SavedFile>, String> {
            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.to_string()),
            };
            if meta.len() > MAX_STATE_BYTES {
                return Err(format!("larger than {MAX_STATE_BYTES} bytes"));
            }
            let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| e.to_string())
        };
        let file = match read() {
            Ok(Some(f)) if f.version == 1 => f,
            Ok(None) => return,
            Ok(Some(_)) => {
                tracing::warn!(path = %path.display(), "API quota state of another version ignored");
                return;
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "API quota state not read; counting from zero");
                return;
            }
        };
        let (day, month) = (window(2, now).0, window(3, now).0);
        for s in file.counters {
            if s.s.is_empty() || s.s.len() > 512 {
                continue;
            }
            let class = class(&s.s);
            let mut shard = self.shard(&s.s);
            let new = !shard.contains_key(s.s.as_str());
            if new
                && self.entries[class].load(Ordering::Relaxed)
                    >= [MAX_COUNTERS, MAX_OPEN_COUNTERS][class]
            {
                continue;
            }
            let c = shard.entry(s.s.as_str().into()).or_default();
            c.roll(now);
            if s.day[0] == day {
                c.counts[2] = c.counts[2].max(s.day[1]);
                c.limited |= 1 << 2;
            }
            if s.month[0] == month {
                c.counts[3] = c.counts[3].max(s.month[1]);
                c.limited |= 1 << 3;
            }
            if new {
                self.entries[class].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Writes the day and month counters to `dir` when something changed
    /// since the last save: a temporary file, synced, renamed over the
    /// state file, the directory synced. `Ok(false)`: nothing to write.
    pub fn save(&self, dir: &Path, now: u64) -> std::io::Result<bool> {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return Ok(false);
        }
        let (day, month) = (window(2, now).0, window(3, now).0);
        let mut counters = Vec::new();
        for shard in &*self.shards {
            let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (k, c) in shard.iter() {
                let d = if c.starts[2] == day { c.counts[2] } else { 0 };
                let m = if c.starts[3] == month { c.counts[3] } else { 0 };
                if d > 0 || m > 0 {
                    counters.push(Saved {
                        s: k.to_string(),
                        day: [day, d],
                        month: [month, m],
                    });
                }
            }
        }
        let body = serde_json::to_vec(&SavedFile {
            version: 1,
            counters,
        })
        .map_err(std::io::Error::other)?;
        let result = write_atomically(dir, STATE_FILE, &body);
        if result.is_err() {
            // Tried again at the next flush.
            self.dirty.store(true, Ordering::Relaxed);
        }
        result.map(|()| true)
    }
}

/// `dir/name` replaced by `body` without a moment where it is partly
/// written.
pub(crate) fn write_atomically(dir: &Path, name: &str, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp: PathBuf = dir.join(format!(".{name}.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))?;
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_windows() {
        // 2026-12-13T10:20:30Z
        let t = 1_797_157_230;
        assert_eq!(window(0, t), (1_797_157_200, 1_797_157_260));
        assert_eq!(window(1, t), (1_797_156_000, 1_797_159_600));
        assert_eq!(window(2, t), (1_797_120_000, 1_797_206_400));
        // December 2026 → January 2027.
        assert_eq!(window(3, t), (1_796_083_200, 1_798_761_600));
        // February of a leap year has 29 days.
        let feb_2028 = u64::try_from(days(2028, 2, 10)).unwrap() * 86_400;
        let (s, e) = window(3, feb_2028);
        assert_eq!((e - s) / 86_400, 29);
        for d in -800_000..800_000i64 {
            if d % 997 == 0 {
                let (y, m, dd) = civil(d);
                assert_eq!(days(y, m, dd), d);
            }
        }
    }

    #[test]
    fn quotas_count_refuse_and_reset_with_the_window() {
        let q = QuotaStore::default();
        let limits = Limits([Some(2), None, Some(3), None]);
        let t = 1_797_157_230;
        assert!(q.take("c:a", &limits, t).is_ok());
        let u = q.take("c:a", &limits, t + 1).expect("second");
        assert_eq!(u.tightest(), Some((0, 0, 29)));
        let refused = q.take("c:a", &limits, t + 2).unwrap_err();
        assert_eq!(refused.used[0], 2);
        // The next minute: the minute window resets, the day does not.
        let u = q.take("c:a", &limits, t + 60).expect("next minute");
        assert_eq!(u.used, [1, 3, 3, 3]);
        assert!(q.take("c:a", &limits, t + 61).is_err(), "day used up");
        // Other subjects are counted apart; give_back undoes a take.
        assert!(q.take("c:b", &limits, t + 61).is_ok());
        q.give_back("c:b", t + 61);
        assert_eq!(q.used("c:b", t + 61), [0; 4]);
        // The next day everything starts again.
        assert!(q.take("c:a", &limits, t + 86_400).is_ok());
    }

    #[test]
    fn headers_name_every_window_and_the_tightest() {
        let u = Usage {
            limits: Limits([Some(10), None, Some(1_000), None]),
            used: [4, 4, 990, 990],
            now: 1_797_157_230,
        };
        let (policy, current) = u.headers().unwrap();
        assert_eq!(policy, "\"minute\";q=10;w=60, \"day\";q=1000;w=86400");
        assert_eq!(current, "\"minute\";r=6;t=30");
        let none = Usage {
            limits: Limits([None; 4]),
            used: [0; 4],
            now: 0,
        };
        assert!(none.headers().is_none());
    }

    #[test]
    fn day_and_month_counters_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "pgw-quota-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let t = 1_797_157_230;
        let limits = Limits([None, None, Some(100), Some(5)]);
        let a = QuotaStore::default();
        for _ in 0..4 {
            a.take("c:acme", &limits, t).unwrap();
        }
        assert!(a.save(&dir, t).unwrap());
        assert!(!a.save(&dir, t).unwrap(), "nothing changed");
        let b = QuotaStore::default();
        b.load(&dir, t + 3_600);
        assert_eq!(b.used("c:acme", t + 3_600), [0, 0, 4, 4]);
        b.take("c:acme", &limits, t + 3_600).unwrap();
        assert!(
            b.take("c:acme", &limits, t + 3_600).is_err(),
            "month used up"
        );
        // Next month the saved month no longer counts.
        let c = QuotaStore::default();
        c.load(&dir, t + 40 * 86_400);
        assert_eq!(c.used("c:acme", t + 40 * 86_400), [0; 4]);
        // A damaged file is ignored, not fatal.
        std::fs::write(dir.join(STATE_FILE), b"{not json").unwrap();
        let d = QuotaStore::default();
        d.load(&dir, t);
        assert!(d.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_flood_of_subjects_does_not_lift_the_route_quota() {
        let q = QuotaStore::default();
        let route = Limits([Some(2), None, None, None]);
        let t = 1_797_157_230;
        // Identity-provider subjects nobody configured fill the table.
        for i in 0..MAX_COUNTERS + 5_000 {
            let _ = q.take(&format!("r:orders\u{0}oauth:as:{i}"), &route, t);
        }
        // A new subject still meets the route's quota (it shares the
        // route's overflow budget, which the flood has used up).
        let allowed = (0..10)
            .filter(|_| q.take("r:orders\u{0}oauth:as:new", &route, t).is_ok())
            .count();
        assert!(allowed <= 2, "{allowed} requests passed a quota of 2");
        // Configured consumers and keys have a budget of their own.
        let consumer = Limits([Some(3), None, None, None]);
        let allowed = (0..10)
            .filter(|_| q.take("c:acme", &consumer, t).is_ok())
            .count();
        assert_eq!(allowed, 3);
        assert!(q.take("r:orders\u{0}acme", &route, t).is_ok());
        assert!(q.take("r:orders\u{0}acme", &route, t).is_ok());
        assert!(q.take("r:orders\u{0}acme", &route, t).is_err());
        // Counters whose limited windows have all passed are dropped (a
        // minute quota does not keep a counter until the month ends).
        let later = t + 120;
        assert!(q.take("r:orders\u{0}oauth:as:fresh", &route, later).is_ok());
        assert!(q.take("r:orders\u{0}oauth:as:fresh", &route, later).is_ok());
        assert!(
            q.take("r:orders\u{0}oauth:as:fresh", &route, later)
                .is_err()
        );
        assert!(q.len() < 100, "{}", q.len());
    }
}
