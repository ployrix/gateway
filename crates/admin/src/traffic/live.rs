//! Live per-route traffic for the panel (`GET /traffic/stream`, Server-Sent
//! Events). One sampler per panel process reads the gateway's existing
//! Prometheus counters every [`INTERVAL`] while at least one stream is open,
//! turns two readings into rates, and broadcasts one pre-serialized event to
//! every stream. The gateway does no extra work per request: this reads the
//! same counters `GET /traffic/routes` reads, once per interval for all
//! viewers instead of once per viewer per poll.
//!
//! Nothing is invented: the first reading, a new route and a counter that
//! went down (the gateway restarted) carry no rate; a failed reading is an
//! `error` event, not zeros.

use super::{OrdF64, RouteTraffic, quantile};
use crate::gateway::GatewayApi;
use bytes::Bytes;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

/// How often the gateway's counters are read while someone watches.
pub const INTERVAL: Duration = Duration::from_secs(2);
/// How often an idle stream gets a comment (keeps proxies from closing it)
/// and its session or token is checked again.
pub const HEARTBEAT: Duration = Duration::from_secs(15);
/// Streams open at once, for the whole panel.
pub const MAX_STREAMS: usize = 32;
/// Streams open at once for one account (tabs, windows, tokens).
pub const MAX_PER_USER: usize = 4;
/// Events kept for a slow stream; past this it skips to the newest.
const CHANNEL: usize = 4;
/// A reading that takes longer is reported as an error.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// One route's rates over the last interval.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RouteRate {
    pub route: String,
    /// The requests no route matched ([`RouteTraffic::unmatched`]).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unmatched: bool,
    /// Answers counted since the gateway started (all classes, and 5xx).
    pub total: u64,
    pub five_xx: u64,
    /// Requests per second; `None` without a usable earlier reading.
    pub rps: Option<f64>,
    /// Requests per second by class (`2xx` …), for classes counted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_class: BTreeMap<String, f64>,
    /// Share of 5xx answers in the interval (0–1); `None` without requests.
    pub error_share: Option<f64>,
    /// Durations in the interval (ms); `None` without requests.
    pub mean_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
}

/// True when any counter of `cur` is below `prev`: the gateway restarted
/// (or its counters were reset), so the difference means nothing.
fn went_down(prev: &RouteTraffic, cur: &RouteTraffic) -> bool {
    cur.total < prev.total
        || cur.seconds_count < prev.seconds_count
        || prev
            .requests
            .iter()
            .any(|(k, &n)| cur.requests.get(k).copied().unwrap_or(0) < n)
        || prev
            .buckets
            .iter()
            .any(|(k, &n)| cur.buckets.get(k).copied().unwrap_or(0) < n)
}

/// Rates between two readings `secs` apart. `prev` is `None` on the first
/// reading; every route then has totals and no rates.
pub fn rates(prev: Option<&[RouteTraffic]>, cur: &[RouteTraffic], secs: f64) -> Vec<RouteRate> {
    let before: HashMap<&str, &RouteTraffic> = prev
        .unwrap_or_default()
        .iter()
        .map(|r| (r.route.as_str(), r))
        .collect();
    cur.iter()
        .map(|r| {
            let five = |t: &RouteTraffic| t.requests.get("5xx").copied().unwrap_or(0);
            let mut out = RouteRate {
                route: r.route.clone(),
                unmatched: r.unmatched,
                total: r.total,
                five_xx: five(r),
                rps: None,
                by_class: BTreeMap::new(),
                error_share: None,
                mean_ms: None,
                p50_ms: None,
                p95_ms: None,
            };
            let Some(p) = before.get(r.route.as_str()) else {
                // New since the last reading: when its requests came is unknown.
                return out;
            };
            if secs.is_nan() || secs <= 0.0 || went_down(p, r) {
                return out;
            }
            let d_total = r.total - p.total;
            out.rps = Some(d_total as f64 / secs);
            out.by_class = r
                .requests
                .iter()
                .map(|(k, &n)| {
                    let before = p.requests.get(k).copied().unwrap_or(0);
                    (k.clone(), (n - before) as f64 / secs)
                })
                .collect();
            if d_total > 0 {
                out.error_share = Some((five(r) - five(p)) as f64 / d_total as f64);
            }
            let d_count = r.seconds_count - p.seconds_count;
            if d_count > 0 {
                let d_sum = (r.seconds_sum - p.seconds_sum).max(0.0);
                out.mean_ms = Some(d_sum / d_count as f64 * 1000.0);
            }
            // Quantiles from the buckets' growth in the interval, when the
            // bucket bounds did not change.
            let same_bounds = p.buckets.is_empty() || p.buckets.keys().eq(r.buckets.keys());
            if same_bounds {
                let delta: BTreeMap<OrdF64, u64> = r
                    .buckets
                    .iter()
                    .map(|(k, &n)| (*k, n - p.buckets.get(k).copied().unwrap_or(0)))
                    .collect();
                out.p50_ms = quantile(&delta, 0.5);
                out.p95_ms = quantile(&delta, 0.95);
            }
            out
        })
        .collect()
}

/// Why a stream was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// [`MAX_STREAMS`] are open.
    Full,
    /// This account has [`MAX_PER_USER`] open.
    PerUser,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(
                f,
                "the panel already serves {MAX_STREAMS} live traffic streams; try again later or read GET /traffic/routes"
            ),
            Self::PerUser => write!(
                f,
                "this account already has {MAX_PER_USER} live traffic streams open; close another panel tab"
            ),
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// Present while the sampler runs.
    tx: Option<broadcast::Sender<Bytes>>,
    /// The newest event, sent first to a stream that joins.
    last: Option<Bytes>,
    open: usize,
    per_user: HashMap<i64, usize>,
}

impl Inner {
    fn admit(&mut self, user: i64) -> Result<(), Refused> {
        if self.open >= MAX_STREAMS {
            return Err(Refused::Full);
        }
        let n = self.per_user.entry(user).or_default();
        if *n >= MAX_PER_USER {
            return Err(Refused::PerUser);
        }
        *n += 1;
        self.open += 1;
        Ok(())
    }

    fn release(&mut self, user: i64) {
        self.open = self.open.saturating_sub(1);
        if let Some(n) = self.per_user.get_mut(&user) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_user.remove(&user);
            }
        }
    }
}

fn lock(m: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The panel's live-traffic hub: stream slots and the shared sampler.
#[derive(Debug, Clone)]
pub struct Hub {
    inner: Arc<Mutex<Inner>>,
    gateway: GatewayApi,
}

/// One open stream's place in the hub; released when the stream ends
/// (the client went away or the session ended).
#[derive(Debug)]
pub struct Subscription {
    rx: broadcast::Receiver<Bytes>,
    first: Option<Bytes>,
    _slot: Slot,
}

#[derive(Debug)]
struct Slot {
    inner: Arc<Mutex<Inner>>,
    user: i64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.inner).release(self.user);
    }
}

impl Hub {
    pub fn new(gateway: GatewayApi) -> Self {
        Self {
            inner: Arc::default(),
            gateway,
        }
    }

    /// Streams open now.
    pub fn open(&self) -> usize {
        lock(&self.inner).open
    }

    /// A place for `user`'s stream; starts the sampler if none runs. Must
    /// be called on the panel's (Actix) runtime.
    pub fn subscribe(&self, user: i64) -> Result<Subscription, Refused> {
        let mut g = lock(&self.inner);
        g.admit(user)?;
        let rx = match &g.tx {
            Some(tx) => tx.subscribe(),
            None => {
                let (tx, rx) = broadcast::channel(CHANNEL);
                g.tx = Some(tx);
                g.last = None;
                actix_web::rt::spawn(sample(self.gateway.clone(), self.inner.clone()));
                rx
            }
        };
        Ok(Subscription {
            rx,
            first: g.last.clone(),
            _slot: Slot {
                inner: self.inner.clone(),
                user,
            },
        })
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One SSE event. Compact JSON has no line breaks, so one `data:` line.
fn event(seq: u64, kind: &str, data: &serde_json::Value) -> Bytes {
    Bytes::from(format!("id: {seq}\nevent: {kind}\ndata: {data}\n\n"))
}

/// The gateway's counters now, or why they could not be read.
async fn read(gateway: &GatewayApi) -> Result<Vec<RouteTraffic>, String> {
    let answer = tokio::time::timeout(READ_TIMEOUT, gateway.get("/metrics"))
        .await
        .map_err(|_| format!("the gateway did not answer in {} s", READ_TIMEOUT.as_secs()))?
        // One text for every reader of the stream; owners find where its
        // admin API is in the gateway's status.
        .map_err(|e| format!("the gateway is unreachable: {}", crate::web::hide_paths(&e)))?;
    if !answer.status.is_success() {
        return Err(format!("the gateway answered {}", answer.status));
    }
    Ok(super::parse(&String::from_utf8_lossy(&answer.body)))
}

/// The shared sampler: runs while streams are open, then stops (the next
/// stream starts a new one, with a fresh first reading).
async fn sample(gateway: GatewayApi, inner: Arc<Mutex<Inner>>) {
    let mut tick = tokio::time::interval(INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prev: Option<(Instant, Vec<RouteTraffic>)> = None;
    let mut seq = 0_u64;
    loop {
        tick.tick().await;
        {
            // Checked and cleared under the lock `subscribe` takes, so a
            // stream that joins now starts a new sampler instead.
            let mut g = lock(&inner);
            if g.open == 0 {
                g.tx = None;
                g.last = None;
                return;
            }
        }
        seq += 1;
        let frame = match read(&gateway).await {
            Ok(routes) => {
                let now = Instant::now();
                let since = prev.as_ref().map(|(t, _)| now.duration_since(*t));
                let r = rates(
                    prev.as_ref().map(|(_, p)| p.as_slice()),
                    &routes,
                    since.map_or(0.0, |d| d.as_secs_f64()),
                );
                prev = Some((now, routes));
                event(
                    seq,
                    "traffic",
                    &serde_json::json!({
                        "at_ms": unix_ms(),
                        "interval_ms": since.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        "routes": r,
                    }),
                )
            }
            Err(e) => event(
                seq,
                "error",
                &serde_json::json!({"at_ms": unix_ms(), "error": e}),
            ),
        };
        let mut g = lock(&inner);
        if let Some(tx) = &g.tx {
            // No receiver right now is fine: `last` still gets it.
            let _ = tx.send(frame.clone());
        }
        g.last = Some(frame);
    }
}

/// Sent first: makes the browser see the stream open at once.
const OPENED: &[u8] = b": live traffic\n\n";
const BEAT: &[u8] = b": keep-alive\n\n";
/// Sent before closing a stream whose session or token is no longer valid.
const ENDED: &[u8] = b"event: end\ndata: {\"reason\":\"signed out or permission removed\"}\n\n";

struct Client<F> {
    sub: Subscription,
    pending: Option<Bytes>,
    beat: tokio::time::Interval,
    still_allowed: F,
    done: bool,
}

/// The body of one stream: the opening comment and newest event, then each
/// broadcast event, a heartbeat every [`HEARTBEAT`] after the caller's
/// credentials were checked again with `still_allowed`, and an `end` event
/// when they no longer are. Dropped (with its slot) when the client leaves.
pub fn body<F, Fut>(
    sub: Subscription,
    still_allowed: F,
) -> impl futures::Stream<Item = Result<Bytes, actix_web::Error>> + 'static
where
    F: FnMut() -> Fut + 'static,
    Fut: Future<Output = bool> + 'static,
{
    let mut opening = OPENED.to_vec();
    if let Some(f) = &sub.first {
        opening.extend_from_slice(f);
    }
    let start = tokio::time::Instant::now() + HEARTBEAT;
    let client = Client {
        sub,
        pending: Some(Bytes::from(opening)),
        beat: tokio::time::interval_at(start, HEARTBEAT),
        still_allowed,
        done: false,
    };
    futures::stream::unfold(client, |mut c| async move {
        if c.done {
            return None;
        }
        if let Some(b) = c.pending.take() {
            return Some((Ok(b), c));
        }
        loop {
            tokio::select! {
                r = c.sub.rx.recv() => match r {
                    Ok(f) => return Some((Ok(f), c)),
                    // A slow client skips to the newest events.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
                _ = c.beat.tick() => {
                    if (c.still_allowed)().await {
                        return Some((Ok(Bytes::from_static(BEAT)), c));
                    }
                    c.done = true;
                    return Some((Ok(Bytes::from_static(ENDED)), c));
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(name: &str, ok: u64, five: u64, sum: f64, buckets: &[(f64, u64)]) -> RouteTraffic {
        let mut requests = BTreeMap::new();
        requests.insert("2xx".to_owned(), ok);
        if five > 0 {
            requests.insert("5xx".to_owned(), five);
        }
        RouteTraffic {
            route: name.to_owned(),
            unmatched: name == super::super::UNMATCHED_LABEL,
            requests,
            total: ok + five,
            seconds_sum: sum,
            seconds_count: ok + five,
            p50_ms: None,
            p95_ms: None,
            buckets: buckets.iter().map(|&(le, n)| (OrdF64(le), n)).collect(),
        }
    }

    fn one<'a>(r: &'a [RouteRate], name: &str) -> &'a RouteRate {
        r.iter().find(|x| x.route == name).expect("route")
    }

    #[test]
    fn the_first_reading_has_totals_and_no_rates() {
        let cur = [route("shop", 10, 0, 1.0, &[(0.1, 10), (f64::INFINITY, 10)])];
        let r = rates(None, &cur, 0.0);
        let s = one(&r, "shop");
        assert_eq!(
            (s.total, s.rps, s.mean_ms, s.p95_ms),
            (10, None, None, None)
        );
        assert!(s.by_class.is_empty());
    }

    #[test]
    fn differences_over_the_interval() {
        let prev = [route(
            "shop",
            100,
            0,
            1.0,
            &[(0.01, 50), (0.1, 100), (f64::INFINITY, 100)],
        )];
        let cur = [route(
            "shop",
            145,
            5,
            2.0,
            &[(0.01, 50), (0.1, 140), (f64::INFINITY, 150)],
        )];
        let r = rates(Some(&prev), &cur, 5.0);
        let s = one(&r, "shop");
        assert_eq!(s.rps, Some(10.0));
        assert_eq!(s.by_class["2xx"], 9.0);
        assert_eq!(s.by_class["5xx"], 1.0);
        assert!((s.error_share.expect("share") - 0.1).abs() < 1e-9);
        assert!((s.mean_ms.expect("mean") - 20.0).abs() < 1e-9);
        // 50 new samples: none ≤10 ms, 40 ≤100 ms, 10 above. Rank 25 lies
        // in the 10–100 ms bucket; rank 47.5 beyond the last finite bound.
        let p50 = s.p50_ms.expect("p50");
        assert!((p50 - (10.0 + 90.0 * 25.0 / 40.0)).abs() < 1e-6, "{p50}");
        assert_eq!(s.p95_ms, Some(100.0));
        assert_eq!((s.total, s.five_xx), (150, 5));
    }

    #[test]
    fn a_counter_that_went_down_gives_no_rate_instead_of_a_negative_one() {
        let prev = [route("shop", 100, 3, 1.0, &[(f64::INFINITY, 103)])];
        // The gateway restarted: fewer requests, fewer 5xx, fewer samples.
        let cur = [route("shop", 7, 0, 0.1, &[(f64::INFINITY, 7)])];
        let s = rates(Some(&prev), &cur, 2.0);
        let s = one(&s, "shop");
        assert_eq!(
            (s.rps, s.error_share, s.mean_ms, s.p50_ms),
            (None, None, None, None)
        );
        assert_eq!(s.total, 7);
        // Only the 5xx class went down (the total grew): still a reset.
        let prev = [route("shop", 10, 5, 1.0, &[])];
        let cur = [route("shop", 20, 1, 1.0, &[])];
        assert_eq!(one(&rates(Some(&prev), &cur, 2.0), "shop").rps, None);
    }

    #[test]
    fn new_and_removed_routes() {
        let prev = [
            route("gone", 5, 0, 0.1, &[]),
            route("shop", 10, 0, 1.0, &[]),
        ];
        let cur = [route("new", 4, 0, 0.1, &[]), route("shop", 10, 0, 1.0, &[])];
        let r = rates(Some(&prev), &cur, 2.0);
        let names: Vec<&str> = r.iter().map(|x| x.route.as_str()).collect();
        assert_eq!(names, ["new", "shop"], "a removed route is not reported");
        assert_eq!(one(&r, "new").rps, None, "a new route has no rate yet");
        let quiet = one(&r, "shop");
        assert_eq!(quiet.rps, Some(0.0), "a measured quiet route is zero");
        assert_eq!(
            (quiet.error_share, quiet.mean_ms, quiet.p50_ms),
            (None, None, None)
        );
    }

    #[test]
    fn no_interval_no_rate() {
        let prev = [route("shop", 1, 0, 0.1, &[])];
        let cur = [route("shop", 2, 0, 0.2, &[])];
        assert_eq!(one(&rates(Some(&prev), &cur, 0.0), "shop").rps, None);
    }

    #[test]
    fn slots_are_bounded_in_total_and_per_account() {
        let mut i = Inner::default();
        for _ in 0..MAX_PER_USER {
            i.admit(1).expect("slot");
        }
        assert_eq!(i.admit(1), Err(Refused::PerUser));
        let mut user = 2;
        while i.open < MAX_STREAMS {
            i.admit(user).expect("slot");
            user += 1;
        }
        assert_eq!(i.admit(9999), Err(Refused::Full));
        i.release(1);
        assert_eq!(i.admit(1), Ok(()), "a released slot can be taken again");
        for _ in 0..MAX_PER_USER {
            i.release(1);
        }
        assert!(!i.per_user.contains_key(&1));
        assert_eq!(i.open, MAX_STREAMS - MAX_PER_USER);
    }

    #[test]
    fn events_are_one_data_line() {
        let e = event(7, "traffic", &serde_json::json!({"route": "a\nb"}));
        let text = std::str::from_utf8(&e).expect("utf8");
        assert_eq!(
            text,
            "id: 7\nevent: traffic\ndata: {\"route\":\"a\\nb\"}\n\n"
        );
    }
}
