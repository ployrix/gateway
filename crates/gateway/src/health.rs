//! Active health checks.
//!
//! Health state lives per (upstream id, target address) and survives
//! configuration reloads, so a reload never makes a healthy target look
//! new. A target added to an upstream that has a health check starts
//! unhealthy; [`HealthRegistry::apply`] checks such targets once before the
//! new snapshot goes live, so a blue-green switch does not open a window
//! where the new target is known but not yet trusted.

use crate::client::UpstreamConnector;
use crate::endpoint::EndpointAddr;
use crate::metrics::Metrics;
use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ployrix_gateway_config::{HealthCheck, PassiveHealth};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;

#[repr(align(64))]
#[derive(Debug, Default)]
struct HotCounters {
    /// Requests sent to the target whose response has not finished.
    in_flight: AtomicUsize,
    /// Answers by status class (1xx to 5xx), including the 502 and 504 the
    /// gateway answers for this target when it fails. Kept while the target
    /// stays in the configuration, so a reader compares two readings.
    responses: [AtomicU64; 5],
}

/// The state of one target: active check result, requests in flight and
/// the passive breaker. Lives in the registry, so it survives reloads.
/// Read-mostly health/breaker fields are separated from per-request RMW
/// counters (`HotCounters`) onto distinct 64-byte cache lines.
#[repr(align(64))]
#[derive(Debug)]
pub struct TargetHealth {
    healthy: AtomicBool,
    trial: AtomicBool,
    successes: AtomicU32,
    failures: AtomicU32,
    /// Consecutive failed requests (passive health).
    passive_failures: AtomicU32,
    /// Ejections in a row, for the growing ejection time.
    ejections: AtomicU32,
    /// Millisecond (on [`now_ms`]'s clock) until which the target is
    /// ejected; 0 when the breaker is closed.
    ejected_until: AtomicU64,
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
    Trial,
}

const MAX_EJECTION_MS: u64 = 3_600_000;

impl TargetHealth {
    pub fn new(healthy: bool) -> Self {
        Self {
            healthy: AtomicBool::new(healthy),
            trial: AtomicBool::new(false),
            successes: AtomicU32::new(0),
            failures: AtomicU32::new(0),
            passive_failures: AtomicU32::new(0),
            ejections: AtomicU32::new(0),
            ejected_until: AtomicU64::new(0),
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

    #[inline]
    pub fn in_flight(&self) -> usize {
        self.hot.in_flight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn begin(&self) {
        self.hot.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn end(&self) {
        self.hot.in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    /// Whether the passive breaker ejected the target (now or until a trial
    /// succeeds).
    pub fn is_ejected(&self) -> bool {
        self.ejected_until.load(Ordering::Acquire) != 0
    }

    /// Whether the breaker lets a request through at `now`, without taking
    /// the trial slot.
    pub fn may_admit(&self, now: u64) -> bool {
        let until = self.ejected_until.load(Ordering::Acquire);
        until == 0 || (now >= until && !self.trial.load(Ordering::Acquire))
    }

    /// Takes a request slot: `Yes` with the breaker closed, `Trial` for the
    /// one request let through after an ejection, `No` otherwise.
    pub fn admit(&self, now: u64) -> Admission {
        let until = self.ejected_until.load(Ordering::Acquire);
        if until == 0 {
            return Admission::Yes;
        }
        if now < until {
            return Admission::No;
        }
        match self
            .trial
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Admission::Trial,
            Err(_) => Admission::No,
        }
    }

    /// Records a request's outcome for the passive breaker.
    pub fn passive_result(&self, ok: bool, trial: bool, cfg: &PassiveHealth, now: u64) {
        if ok {
            self.passive_failures.store(0, Ordering::Relaxed);
            // Only the trial closes the breaker: a request admitted before
            // the ejection proves nothing about the target now.
            if trial {
                self.ejections.store(0, Ordering::Relaxed);
                self.ejected_until.store(0, Ordering::Release);
                self.trial.store(false, Ordering::Release);
            }
            return;
        }
        let eject = if trial {
            true
        } else {
            let n = self
                .passive_failures
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            n >= cfg.max_failures && !self.is_ejected()
        };
        if eject {
            self.passive_failures.store(0, Ordering::Relaxed);
            let n = self.ejections.fetch_add(1, Ordering::Relaxed).min(6);
            let ms = cfg
                .ejection_seconds
                .saturating_mul(1000)
                .saturating_mul(1 << n)
                .min(MAX_EJECTION_MS);
            self.ejected_until
                .store(now.saturating_add(ms), Ordering::Release);
            self.trial.store(false, Ordering::Release);
        }
    }

    /// A trial that ended without an outcome (the client went away): the
    /// next request after the ejection may try again.
    pub fn release_trial(&self) {
        self.trial.store(false, Ordering::Release);
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    pub fn set(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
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

#[derive(Debug)]
struct Entry {
    health: Arc<TargetHealth>,
    check: Option<HealthCheck>,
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
    /// Made with the first active check, dropped with the last one.
    client: Option<CheckClient>,
    metrics: Arc<Metrics>,
}

impl HealthRegistry {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            entries: HashMap::new(),
            client: None,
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

    /// Whether the client for active checks exists.
    pub fn has_client(&self) -> bool {
        self.client.is_some()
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
        wanted: HashMap<Key, Option<HealthCheck>>,
    ) -> HashMap<Key, Arc<TargetHealth>> {
        for key in self.entries.keys() {
            if !wanted.contains_key(key) {
                self.metrics.forget_target(&key.0, &key.1);
            }
        }
        self.entries.retain(|key, _| wanted.contains_key(key));
        // The check client exists only while some target has a check.
        let client = if wanted.values().any(Option::is_some) {
            Some(
                self.client
                    .get_or_insert_with(|| {
                        Client::builder(TokioExecutor::new())
                            .pool_max_idle_per_host(0)
                            .build(UpstreamConnector::new(Duration::from_secs(5)))
                    })
                    .clone(),
            )
        } else {
            self.client = None;
            None
        };

        let mut first_checks = Vec::new();
        for (key, check) in &wanted {
            match self.entries.get_mut(key) {
                Some(entry) if entry.check == *check => {}
                Some(entry) => {
                    // Check settings changed: keep the state, restart the task.
                    if let Some(t) = entry.task.take() {
                        t.abort();
                    }
                    if check.is_none() {
                        entry.health.set(true);
                    }
                    entry.check = check.clone();
                    entry.task = check.as_ref().zip(client.as_ref()).map(|(c, client)| {
                        spawn_checker(
                            client,
                            &self.metrics,
                            key.clone(),
                            entry.health.clone(),
                            c.clone(),
                        )
                    });
                }
                None => {
                    let health = Arc::new(TargetHealth::new(check.is_none()));
                    if let Some(c) = check {
                        first_checks.push((key.clone(), health.clone(), c.clone()));
                    }
                    self.entries.insert(
                        key.clone(),
                        Entry {
                            health,
                            check: check.clone(),
                            task: None,
                        },
                    );
                }
            }
        }

        // A target with a check implies the client.
        if let Some(client) = client {
            let probes = first_checks.iter().map(|(key, health, check)| {
                let (client, addr, health, check) =
                    (client.clone(), key.1.clone(), health.clone(), check.clone());
                async move {
                    if probe(&client, &addr, &check).await {
                        // One pass admits a new target only when the
                        // threshold is 1; otherwise the task finishes the
                        // count.
                        let _ = health.record(true, &check);
                    }
                }
            });
            join_all(probes).await;
            for (key, health, check) in first_checks {
                let task = spawn_checker(&client, &self.metrics, key.clone(), health, check);
                if let Some(e) = self.entries.get_mut(&key) {
                    e.task = Some(task);
                }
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

type CheckClient = Client<UpstreamConnector, Empty<bytes::Bytes>>;

fn spawn_checker(
    client: &CheckClient,
    metrics: &Arc<Metrics>,
    key: Key,
    health: Arc<TargetHealth>,
    check: HealthCheck,
) -> JoinHandle<()> {
    let client = client.clone();
    let metrics = metrics.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(check.interval_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let ok = probe(&client, &key.1, &check).await;
            if let Some(state) = health.record(ok, &check) {
                metrics.set_target_health(&key.0, &key.1, state);
                if state {
                    tracing::info!(upstream = %key.0, target = %key.1, "target is healthy");
                } else {
                    tracing::warn!(upstream = %key.0, target = %key.1, "target is unhealthy");
                }
            }
        }
    })
}

async fn probe(client: &CheckClient, addr: &EndpointAddr, check: &HealthCheck) -> bool {
    // A check port replaces a TCP target's port; a Unix socket has none
    // (validation refuses the combination).
    let addr = match (addr, check.port) {
        (EndpointAddr::Tcp(a), Some(port)) => EndpointAddr::Tcp(SocketAddr::new(a.ip(), port)),
        _ => addr.clone(),
    };
    let Some(authority) = addr.authority() else {
        return false;
    };
    let host = check.host.clone().unwrap_or_else(|| match addr {
        EndpointAddr::Tcp(a) => a.to_string(),
        EndpointAddr::Unix(_) => "localhost".to_owned(),
    });
    let Ok(req) = http::Request::get(format!("http://{authority}{}", check.path))
        .header(http::header::HOST, host)
        .header(http::header::USER_AGENT, "ployrix-gateway-health")
        .body(Empty::new())
    else {
        return false;
    };
    match tokio::time::timeout(Duration::from_millis(check.timeout_ms), client.request(req)).await {
        Ok(Ok(resp)) => {
            let s = resp.status();
            s.is_success() || s.is_redirection()
        }
        _ => false,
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
