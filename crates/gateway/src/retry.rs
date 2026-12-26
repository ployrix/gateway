//! A route's retry policy as the data plane applies it
//! ([`ployrix_gateway_config::RetryPolicy`]).
//!
//! The decision to retry is taken only before anything of the response
//! went to the client, only for requests without a body (nothing streamed
//! needs replaying) and with an allowed (idempotent) method, and only while
//! the route's budget allows: within each 10-second window, retries are at
//! most `budget_percent` of the route's requests, or
//! `min_retries_per_second` × 10, whichever is larger.
//!
//! What the gateway does without a policy is not decided here: a request
//! goes to another target when no connection could be made
//! (`crate::proxy::one_more`), and once more to the same one when it was
//! lost with a kept connection (`crate::client::NoAnswer`). The latter it
//! does with a policy as well, which is not asked and charged nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::{Method, StatusCode};
use prometheus_client::metrics::counter::Counter;

const WINDOW_SECS: u64 = 10;

/// Why an attempt is retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Connect,
    Timeout,
    Status,
}

/// The counters of one route's retries.
#[derive(Debug)]
struct Counters {
    connect: Counter,
    timeout: Counter,
    status: Counter,
    exhausted: Counter,
}

/// Requests and retries of the current window, packed so one atomic holds
/// the window number with each count.
#[derive(Debug, Default)]
struct Budget {
    /// `window << 32 | requests`.
    requests: AtomicU64,
    /// `window << 32 | retries`.
    retries: AtomicU64,
}

fn window() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / WINDOW_SECS)
        & 0xffff_ffff
}

/// Adds one to the count in `cell` for window `w` (restarting it in a new
/// window) when `allow(count)`; the count before, or `None` when refused.
fn bump(cell: &AtomicU64, w: u64, allow: impl Fn(u64) -> bool) -> Option<u64> {
    let mut cur = cell.load(Ordering::Relaxed);
    loop {
        let count = if cur >> 32 == w { cur & 0xffff_ffff } else { 0 };
        if !allow(count) {
            return None;
        }
        let next = (w << 32) | (count + 1).min(0xffff_ffff);
        match cell.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(count),
            Err(actual) => cur = actual,
        }
    }
}

/// A compiled retry policy with its budget and counters.
#[derive(Debug)]
pub struct RetryRt {
    pub attempts: u32,
    methods: u8,
    on_connect: bool,
    on_timeout: bool,
    statuses: Box<[u16]>,
    pub per_try: Option<Duration>,
    pub deadline: Option<Duration>,
    backoff: Duration,
    max_backoff: Duration,
    percent: u64,
    min_per_window: u64,
    budget: Budget,
    counters: Counters,
}

fn method_bit(m: &Method) -> u8 {
    match *m {
        Method::GET => 1,
        Method::HEAD => 2,
        Method::OPTIONS => 4,
        Method::PUT => 8,
        Method::DELETE => 16,
        _ => 0,
    }
}

impl RetryRt {
    pub fn new(
        p: &ployrix_gateway_config::RetryPolicy,
        route: &str,
        metrics: &crate::metrics::Metrics,
    ) -> Self {
        let methods = p
            .methods
            .iter()
            .filter_map(|m| Method::from_bytes(m.as_bytes()).ok())
            .fold(0, |acc, m| acc | method_bit(&m));
        Self {
            attempts: p.attempts.clamp(1, 5),
            methods,
            on_connect: p.on_connect_failure,
            on_timeout: p.on_timeout && p.per_try_timeout_ms.is_some(),
            statuses: p.statuses.clone().into_boxed_slice(),
            per_try: p.per_try_timeout_ms.map(Duration::from_millis),
            deadline: p.deadline_ms.map(Duration::from_millis),
            backoff: Duration::from_millis(p.backoff_ms),
            max_backoff: Duration::from_millis(p.max_backoff_ms.max(p.backoff_ms)),
            percent: u64::from(p.budget_percent.clamp(1, 100)),
            min_per_window: u64::from(p.min_retries_per_second) * WINDOW_SECS,
            budget: Budget::default(),
            counters: Counters {
                connect: metrics.retry_counter(route, "connect"),
                timeout: metrics.retry_counter(route, "timeout"),
                status: metrics.retry_counter(route, "status"),
                exhausted: metrics.retry_counter(route, "budget_exhausted"),
            },
        }
    }

    /// Whether this request may be retried at all (and is counted in the
    /// budget's requests).
    pub fn admit(&self, method: &Method, bodyless: bool) -> bool {
        let ok = bodyless && self.methods & method_bit(method) != 0;
        if ok {
            let _ = bump(&self.budget.requests, window(), |_| true);
        }
        ok
    }

    pub fn on_connect(&self) -> bool {
        self.on_connect
    }

    pub fn on_timeout(&self) -> bool {
        self.on_timeout
    }

    pub fn on_status(&self, s: StatusCode) -> bool {
        self.statuses.contains(&s.as_u16())
    }

    /// Takes one retry from the budget; `false` (and counted) when spent.
    pub fn take(&self, reason: Reason) -> bool {
        let w = window();
        let requests = {
            let cur = self.budget.requests.load(Ordering::Relaxed);
            if cur >> 32 == w { cur & 0xffff_ffff } else { 0 }
        };
        let allowed = (requests * self.percent / 100).max(self.min_per_window);
        if bump(&self.budget.retries, w, |n| n < allowed).is_none() {
            self.counters.exhausted.inc();
            return false;
        }
        match reason {
            Reason::Connect => self.counters.connect.inc(),
            Reason::Timeout => self.counters.timeout.inc(),
            Reason::Status => self.counters.status.inc(),
        };
        true
    }

    /// The wait before retry number `n` (1 for the first): `backoff_ms`
    /// doubled each time, capped, with jitter in its upper half.
    pub fn wait(&self, n: u32) -> Duration {
        let base = self
            .backoff
            .saturating_mul(1u32 << n.saturating_sub(1).min(16))
            .min(self.max_backoff);
        if base.is_zero() {
            return base;
        }
        let nanos = u64::try_from(base.as_nanos()).unwrap_or(u64::MAX);
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos() as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        Duration::from_nanos(nanos / 2 + seed % (nanos / 2 + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(json: serde_json::Value) -> RetryRt {
        let p: ployrix_gateway_config::RetryPolicy = serde_json::from_value(json).expect("policy");
        RetryRt::new(&p, "r", &crate::metrics::Metrics::new())
    }

    #[test]
    fn only_allowed_bodyless_methods_are_admitted() {
        let r = policy(serde_json::json!({}));
        assert!(r.admit(&Method::GET, true));
        assert!(r.admit(&Method::HEAD, true));
        assert!(!r.admit(&Method::GET, false), "a body is never replayed");
        assert!(!r.admit(&Method::POST, true));
        assert!(!r.admit(&Method::PUT, true), "not in the default list");
        let r = policy(serde_json::json!({"methods": ["PUT", "POST"]}));
        assert!(r.admit(&Method::PUT, true));
        assert!(!r.admit(&Method::POST, true), "never, even if listed");
    }

    #[test]
    fn the_budget_bounds_retries() {
        let r = policy(serde_json::json!({"budget_percent": 10, "min_retries_per_second": 0}));
        for _ in 0..100 {
            r.admit(&Method::GET, true);
        }
        let granted = (0..50).filter(|_| r.take(Reason::Connect)).count();
        assert_eq!(granted, 10, "10 % of 100 requests");
        let r = policy(serde_json::json!({"budget_percent": 1, "min_retries_per_second": 1}));
        let granted = (0..50).filter(|_| r.take(Reason::Status)).count();
        assert_eq!(granted, 10, "the floor: 1 per second over 10 s");
    }

    #[test]
    fn waits_grow_capped_with_jitter() {
        let r = policy(serde_json::json!({"backoff_ms": 100, "max_backoff_ms": 300}));
        for (n, cap) in [(1, 100), (2, 200), (3, 300), (6, 300)] {
            let w = r.wait(n);
            assert!(
                w >= Duration::from_millis(cap / 2) && w <= Duration::from_millis(cap),
                "{n}: {w:?}"
            );
        }
        let r = policy(serde_json::json!({"backoff_ms": 0, "max_backoff_ms": 0}));
        assert_eq!(r.wait(3), Duration::ZERO);
    }
}
