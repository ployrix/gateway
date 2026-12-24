//! Bounds on expensive work that anyone who reaches the panel can start:
//! password hashing (Argon2id takes 19 MiB per run, bcrypt cost 12 a
//! quarter second of CPU), sign-ins in flight per address and basic-auth
//! hashes per account. A flood is answered quickly (503 or 429) instead of
//! queueing without bound.

use crate::store::{Result, StoreError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Argon2 runs at once (each holds 19 MiB).
pub const ARGON2_PERMITS: usize = 4;
/// bcrypt runs at once.
pub const BCRYPT_PERMITS: usize = 2;
/// How long a request waits for a free hashing slot before it is refused.
pub const GATE_WAIT: Duration = Duration::from_secs(2);
/// Sign-ins in flight from one client address.
pub const LOGIN_IN_FLIGHT_PER_IP: usize = 2;
/// Basic-auth hashes per account and minute.
pub const HASHES_PER_MINUTE: u32 = 20;
/// Test messages per account and minute.
pub const MAIL_TESTS_PER_MINUTE: u32 = 5;
/// Backups made on request per account and hour.
pub const BACKUPS_PER_HOUR: u32 = 12;
/// How long a sign-in waits for its turn while an account's password checks
/// run one at a time.
pub const SLOWED_TURN_WAIT: Duration = Duration::from_secs(30);

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs blocking, heavy work on the blocking pool, at most `permits` at a
/// time. A caller waits at most `wait` for a permit, then gets
/// [`StoreError::Busy`]. The permit moves into the blocking task, so it is
/// held until the work ends even when the request is dropped.
#[derive(Debug)]
pub struct HashGate {
    sem: Arc<Semaphore>,
    wait: Duration,
}

impl HashGate {
    pub fn new(permits: usize, wait: Duration) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(permits)),
            wait,
        }
    }

    pub async fn run<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = tokio::time::timeout(self.wait, self.sem.clone().acquire_owned())
            .await
            .map_err(|_| StoreError::Busy)?
            .map_err(|_| StoreError::Busy)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|e| StoreError::Other(format!("hashing task failed: {e}")))
    }
}

/// Requests in flight per key (a client address); entries go when their
/// last request ends, so the map holds at most the open requests.
#[derive(Debug)]
pub struct InFlight {
    max: usize,
    map: Mutex<HashMap<String, usize>>,
}

/// A place in an [`InFlight`] count, given back on drop.
#[derive(Debug)]
pub struct Slot<'a> {
    owner: &'a InFlight,
    key: String,
}

impl InFlight {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// A slot for `key`, or `None` when it has `max` in flight already.
    pub fn enter(&self, key: &str) -> Option<Slot<'_>> {
        let mut m = locked(&self.map);
        let n = m.entry(key.to_owned()).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(Slot {
            owner: self,
            key: key.to_owned(),
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut m = locked(&self.owner.map);
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// One holder at a time per key, the others waiting their turn in the
/// order they came. One origin (a client address) has at most one place
/// per key, holding or waiting: whoever sends many requests from one
/// address occupies one place of the queue, not many. Entries go when
/// their last place is given back, so the map holds at most the open
/// requests.
#[derive(Debug, Default)]
pub struct Turns {
    map: Mutex<HashMap<String, TurnQueue>>,
}

#[derive(Debug)]
struct TurnQueue {
    sem: Arc<Semaphore>,
    /// The origins that hold the turn or wait for it.
    origins: std::collections::HashSet<String>,
}

/// Why [`Turns::take`] gave no turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoTurn {
    /// The origin already holds the turn for this key or waits for it.
    AlreadyQueued,
    /// The turn did not come in the time allowed.
    TimedOut,
}

/// A turn, ended on drop.
#[derive(Debug)]
pub struct Turn<'a> {
    // Dropped first: the next waiter runs, then the place is given back.
    _permit: tokio::sync::OwnedSemaphorePermit,
    _place: Place<'a>,
}

/// An origin's place in the queue of one key, given back on drop (also
/// when the wait is abandoned or times out).
#[derive(Debug)]
struct Place<'a> {
    owner: &'a Turns,
    key: String,
    origin: String,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut m = locked(&self.owner.map);
        if let Some(q) = m.get_mut(&self.key) {
            q.origins.remove(&self.origin);
            if q.origins.is_empty() {
                m.remove(&self.key);
            }
        }
    }
}

impl Turns {
    /// The turn for `key`, asked for by `origin` and waited for at most
    /// `wait`. Refused at once when `origin` has a place for `key`
    /// already; refused after `wait` when the turn did not come.
    pub async fn take(
        &self,
        key: &str,
        origin: &str,
        wait: Duration,
    ) -> std::result::Result<Turn<'_>, NoTurn> {
        let (sem, place) = {
            let mut m = locked(&self.map);
            let q = m.entry(key.to_owned()).or_insert_with(|| TurnQueue {
                sem: Arc::new(Semaphore::new(1)),
                origins: std::collections::HashSet::new(),
            });
            if !q.origins.insert(origin.to_owned()) {
                return Err(NoTurn::AlreadyQueued);
            }
            let place = Place {
                owner: self,
                key: key.to_owned(),
                origin: origin.to_owned(),
            };
            (q.sem.clone(), place)
        };
        match tokio::time::timeout(wait, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(Turn {
                _permit: permit,
                _place: place,
            }),
            _ => Err(NoTurn::TimedOut),
        }
    }
}

/// How long an address counts as one an account signed in from
/// ([`KnownOrigins`]): 30 days.
pub const KNOWN_ORIGIN_SECS: i64 = 30 * 86_400;
/// Pairs of account and address remembered at most.
pub const KNOWN_ORIGINS_MAX: usize = 4096;

/// The addresses each account signed in from with the right password,
/// for [`KNOWN_ORIGIN_SECS`]. Kept in memory and bounded: when full, the
/// pairs that ran out go, then the one used longest ago. After a restart
/// it is empty until the next sign-in.
#[derive(Debug, Default)]
pub struct KnownOrigins {
    map: Mutex<HashMap<(String, String), i64>>,
}

impl KnownOrigins {
    /// Records a sign-in to `account` from `origin` at `now`.
    pub fn remember(&self, account: &str, origin: &str, now: i64) {
        let mut m = locked(&self.map);
        let pair = (account.to_owned(), origin.to_owned());
        if m.len() >= KNOWN_ORIGINS_MAX && !m.contains_key(&pair) {
            m.retain(|_, at| now - *at < KNOWN_ORIGIN_SECS);
            if m.len() >= KNOWN_ORIGINS_MAX
                && let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone())
            {
                m.remove(&oldest);
            }
        }
        m.insert(pair, now);
    }

    /// Whether `account` signed in from `origin` in the last
    /// [`KNOWN_ORIGIN_SECS`] before `now`.
    pub fn knows(&self, account: &str, origin: &str, now: i64) -> bool {
        locked(&self.map)
            .get(&(account.to_owned(), origin.to_owned()))
            .is_some_and(|at| now - *at < KNOWN_ORIGIN_SECS)
    }
}

/// At most `max` events per key in a fixed window of `window` seconds.
#[derive(Debug)]
pub struct RateLimit {
    max: u32,
    window: i64,
    map: Mutex<HashMap<String, (i64, u32)>>,
}

impl RateLimit {
    pub fn new(max: u32, window: i64) -> Self {
        Self {
            max,
            window,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Counts an event for `key` at `now`; `false` when over the limit.
    pub fn allow(&self, key: &str, now: i64) -> bool {
        let mut m = locked(&self.map);
        if m.len() > 10_000 {
            let w = self.window;
            m.retain(|_, (start, _)| now - *start < w);
        }
        let e = m.entry(key.to_owned()).or_insert((now, 0));
        if now - e.0 >= self.window {
            *e = (now, 0);
        }
        if e.1 >= self.max {
            return false;
        }
        e.1 += 1;
        true
    }
}

/// The limits of one admin process.
#[derive(Debug)]
pub struct Limits {
    pub argon2: HashGate,
    pub bcrypt: HashGate,
    pub login_in_flight: InFlight,
    pub basic_auth_hashes: RateLimit,
    /// Cache purges, per account: each one scans the gateway's cache.
    pub cache_purges: RateLimit,
    /// New filters for watching requests, by account or token: each is an
    /// entry of the audit log.
    pub watched: RateLimit,
    /// "Update now" of the country database: one download per five minutes.
    pub geoip_updates: RateLimit,
    /// Test messages, per account: each connects to the mail server.
    pub mail_tests: RateLimit,
    /// One password check at a time per account, once the account's
    /// sign-ins are slowed down (see `web::auth::login`).
    pub slowed_password_checks: Turns,
    /// How long a sign-in waits for that turn ([`SLOWED_TURN_WAIT`]).
    pub slowed_turn_wait: Duration,
    /// Where each account signed in from lately: such an address does not
    /// queue for the turn.
    pub known_sign_in_origins: KnownOrigins,
    /// Backups made on request, per account: each copies and seals the
    /// whole database.
    pub backups: RateLimit,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            argon2: HashGate::new(ARGON2_PERMITS, GATE_WAIT),
            bcrypt: HashGate::new(BCRYPT_PERMITS, GATE_WAIT),
            login_in_flight: InFlight::new(LOGIN_IN_FLIGHT_PER_IP),
            basic_auth_hashes: RateLimit::new(HASHES_PER_MINUTE, 60),
            cache_purges: RateLimit::new(30, 60),
            watched: RateLimit::new(60, 60),
            geoip_updates: RateLimit::new(1, crate::geoip::UPDATE_NOW_WINDOW),
            mail_tests: RateLimit::new(MAIL_TESTS_PER_MINUTE, 60),
            slowed_password_checks: Turns::default(),
            slowed_turn_wait: SLOWED_TURN_WAIT,
            known_sign_in_origins: KnownOrigins::default(),
            backups: RateLimit::new(BACKUPS_PER_HOUR, 3600),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_hash_gate_never_runs_more_than_its_permits_and_refuses_quickly() {
        let gate = Arc::new(HashGate::new(4, Duration::from_millis(300)));
        let now = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..40 {
            let (gate, now, peak) = (gate.clone(), now.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                gate.run(move || {
                    let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(n, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(100));
                    now.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }));
        }
        let started = std::time::Instant::now();
        let mut ran = 0;
        let mut busy = 0;
        for t in tasks {
            match t.await.expect("task") {
                Ok(()) => ran += 1,
                Err(StoreError::Busy) => busy += 1,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(peak.load(Ordering::SeqCst) <= 4, "peak {peak:?}");
        assert!(ran >= 4, "ran {ran}");
        assert!(busy > 0, "a flood is refused, not queued");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "refusals come quickly"
        );
    }

    #[test]
    fn in_flight_slots_are_bounded_per_key_and_given_back() {
        let f = InFlight::new(2);
        let a = f.enter("1.2.3.4").expect("first");
        let _b = f.enter("1.2.3.4").expect("second");
        assert!(f.enter("1.2.3.4").is_none());
        assert!(
            f.enter("5.6.7.8").is_some(),
            "other addresses are not affected"
        );
        drop(a);
        assert!(f.enter("1.2.3.4").is_some());
    }

    #[tokio::test]
    async fn turns_are_taken_one_at_a_time_per_key_and_in_order() {
        let t = Arc::new(Turns::default());
        let short = Duration::from_millis(10);
        let first = t.take("user:a", "h0", short).await.expect("free");
        // Another key is not held up; the same key waits, then gives up.
        assert!(t.take("user:b", "h0", short).await.is_ok());
        assert_eq!(
            t.take("user:a", "h1", Duration::from_millis(50))
                .await
                .err(),
            Some(NoTurn::TimedOut)
        );
        // Two waiters get the turn in the order they came.
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for i in 0..2 {
            let (t, order) = (t.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let turn = t
                    .take("user:a", &format!("w{i}"), Duration::from_secs(5))
                    .await
                    .expect("turn");
                locked(&order).push(i);
                tokio::time::sleep(Duration::from_millis(30)).await;
                drop(turn);
            }));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        drop(first);
        for w in waiting {
            w.await.expect("join");
        }
        assert_eq!(*locked(&order), vec![0, 1]);
        assert!(locked(&t.map).is_empty(), "nothing is kept once all left");
    }

    #[tokio::test]
    async fn one_origin_has_one_place_per_key() {
        let t = Arc::new(Turns::default());
        let long = Duration::from_secs(5);
        let held = t.take("user:a", "h", long).await.expect("free");
        // The holder's origin and a waiting origin are refused at once.
        let started = std::time::Instant::now();
        assert_eq!(
            t.take("user:a", "h", long).await.err(),
            Some(NoTurn::AlreadyQueued)
        );
        let waiter = {
            let t = t.clone();
            tokio::spawn(async move { t.take("user:a", "w", long).await.map(drop) })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            t.take("user:a", "w", long).await.err(),
            Some(NoTurn::AlreadyQueued)
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "without waiting"
        );
        // Another key is its own queue for the same origin.
        assert!(t.take("user:b", "w", long).await.is_ok());
        drop(held);
        assert_eq!(waiter.await.expect("join"), Ok(()));
        // A place is given back when the turn ends, and when the wait
        // runs out.
        let again = t.take("user:a", "w", long).await.expect("free again");
        assert_eq!(
            t.take("user:a", "x", Duration::from_millis(20)).await.err(),
            Some(NoTurn::TimedOut)
        );
        drop(again);
        assert!(t.take("user:a", "x", long).await.is_ok());
        assert!(locked(&t.map).is_empty());
    }

    #[test]
    fn known_origins_run_out_and_stay_bounded() {
        let k = KnownOrigins::default();
        assert!(!k.knows("user:a", "1.2.3.4", 100));
        k.remember("user:a", "1.2.3.4", 100);
        assert!(k.knows("user:a", "1.2.3.4", 100 + KNOWN_ORIGIN_SECS - 1));
        assert!(!k.knows("user:a", "1.2.3.4", 100 + KNOWN_ORIGIN_SECS));
        assert!(!k.knows("user:b", "1.2.3.4", 100), "per account");
        assert!(!k.knows("user:a", "5.6.7.8", 100), "per address");
        for i in 0..KNOWN_ORIGINS_MAX + 10 {
            k.remember("user:c", &format!("o{i}"), 200 + i as i64);
        }
        assert_eq!(locked(&k.map).len(), KNOWN_ORIGINS_MAX);
        assert!(!k.knows("user:a", "1.2.3.4", 300), "the oldest went first");
        assert!(k.knows("user:c", &format!("o{}", KNOWN_ORIGINS_MAX + 9), 300));
    }

    #[test]
    fn the_rate_limit_counts_per_key_and_window() {
        let r = RateLimit::new(3, 60);
        assert!((0..3).all(|_| r.allow("u1", 100)));
        assert!(!r.allow("u1", 110));
        assert!(r.allow("u2", 110));
        assert!(r.allow("u1", 160), "a new window");
    }
}
