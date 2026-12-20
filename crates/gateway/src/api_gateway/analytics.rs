//! API usage and error analytics, in memory: per route, consumer and API
//! key, requests by status class, latency (a histogram over the series'
//! life and sums per bucket), the last hour by minute and the last day by
//! hour, and the most frequent error statuses.
//!
//! Recording a request touches only atomics of its series, found with a
//! read lock of one shard. Cardinality is bounded twice: at most
//! `max_consumers` distinct consumers are tracked (later ones are
//! `_other`), and at most `max_series` series exist (later ones are counted
//! in their route's `_other` series, one per route). Series outlive
//! configuration changes; the overflow counter tells when the bounds were
//! reached.

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

const SHARDS: usize = 16;
/// The consumer of requests that did not authenticate.
pub const ANONYMOUS: &str = "-";
/// Consumers beyond `max_consumers`, and series beyond `max_series`.
pub const OTHER: &str = "_other";
/// Upper bounds of the latency buckets, in milliseconds (the last bucket
/// is everything above).
pub const LATENCY_MS: [u64; 12] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000];
/// Distinct error statuses kept per series (others are counted as 0).
const MAX_ERROR_CODES: usize = 16;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Requests of one minute or hour.
#[derive(Debug, Default)]
struct Bucket {
    /// The minute or hour number (Unix seconds / 60 or / 3600) the counts
    /// belong to.
    epoch: AtomicU64,
    by_class: [AtomicU64; 5],
    latency_us: AtomicU64,
}

impl Bucket {
    /// Counts into this bucket for `epoch`; the first writer of a new
    /// epoch clears it. Writers racing that switch may lose a count at the
    /// boundary (an accepted imprecision of lock-free buckets).
    fn add(&self, epoch: u64, class: usize, us: u64) {
        let seen = self.epoch.load(Ordering::Acquire);
        if seen != epoch
            && self
                .epoch
                .compare_exchange(seen, epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            for c in &self.by_class {
                c.store(0, Ordering::Relaxed);
            }
            self.latency_us.store(0, Ordering::Relaxed);
        }
        self.by_class[class].fetch_add(1, Ordering::Relaxed);
        self.latency_us.fetch_add(us, Ordering::Relaxed);
    }

    fn read(&self, epoch: u64) -> Option<([u64; 5], u64)> {
        (self.epoch.load(Ordering::Acquire) == epoch).then(|| {
            (
                std::array::from_fn(|i| self.by_class[i].load(Ordering::Relaxed)),
                self.latency_us.load(Ordering::Relaxed),
            )
        })
    }
}

/// What one series is: route, consumer and API key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SeriesKey {
    pub route: Arc<str>,
    pub consumer: Arc<str>,
    pub key: Option<Arc<str>>,
}

/// The counters of one series.
#[derive(Debug)]
pub struct Series {
    pub key: SeriesKey,
    total: [AtomicU64; 5],
    latency: [AtomicU64; LATENCY_MS.len() + 1],
    latency_us: AtomicU64,
    minutes: [Bucket; 60],
    hours: [Bucket; 24],
    errors: Mutex<Vec<(u16, u64)>>,
    /// Prometheus counters by class, when the consumer label is on.
    prometheus: OnceLock<Option<[prometheus_client::metrics::counter::Counter; 5]>>,
    metrics: Arc<crate::metrics::Metrics>,
    consumer_label: Arc<AtomicBool>,
}

impl Series {
    fn new(
        key: SeriesKey,
        metrics: Arc<crate::metrics::Metrics>,
        consumer_label: Arc<AtomicBool>,
    ) -> Self {
        Self {
            key,
            total: Default::default(),
            latency: Default::default(),
            latency_us: AtomicU64::new(0),
            minutes: std::array::from_fn(|_| Bucket::default()),
            hours: std::array::from_fn(|_| Bucket::default()),
            errors: Mutex::new(Vec::new()),
            prometheus: OnceLock::new(),
            metrics,
            consumer_label,
        }
    }

    /// Counts one answered request.
    pub fn record(&self, status: u16, elapsed: std::time::Duration) {
        self.record_at(status, elapsed, now_unix());
    }

    fn record_at(&self, status: u16, elapsed: std::time::Duration, now: u64) {
        let class = usize::from(status / 100).clamp(1, 5) - 1;
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.total[class].fetch_add(1, Ordering::Relaxed);
        let ms = us / 1_000;
        let b = LATENCY_MS
            .iter()
            .position(|limit| ms < *limit)
            .unwrap_or(LATENCY_MS.len());
        self.latency[b].fetch_add(1, Ordering::Relaxed);
        self.latency_us.fetch_add(us, Ordering::Relaxed);
        let (minute, hour) = (now / 60, now / 3_600);
        self.minutes[usize::try_from(minute % 60).unwrap_or(0)].add(minute, class, us);
        self.hours[usize::try_from(hour % 24).unwrap_or(0)].add(hour, class, us);
        if status >= 400 {
            let mut e = self.errors.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = e.iter().position(|(c, _)| *c == status) {
                e[i].1 += 1;
            } else if e.len() < MAX_ERROR_CODES {
                e.push((status, 1));
            } else if let Some(i) = e.iter().position(|(c, _)| *c == 0) {
                e[i].1 += 1;
            } else if let Some(last) = e.last_mut() {
                // The newest slot becomes "other" (0).
                *last = (0, last.1 + 1);
            }
        }
        if self.consumer_label.load(Ordering::Relaxed)
            && let Some(c) = self.prometheus.get_or_init(|| {
                Some(
                    self.metrics
                        .api_consumer_counters(&self.key.route, &self.key.consumer),
                )
            })
        {
            c[class].inc();
        }
    }

    fn totals(&self) -> [u64; 5] {
        std::array::from_fn(|i| self.total[i].load(Ordering::Relaxed))
    }

    /// Latency percentile (upper bound of the bucket, ms; `None` above the
    /// last bound or with no requests).
    fn percentile(&self, p: f64) -> Option<u64> {
        let counts: Vec<u64> = self
            .latency
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let rank = ((total as f64) * p).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, n) in counts.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return LATENCY_MS.get(i).copied();
            }
        }
        None
    }

    /// (by class, latency sum µs) of the window: the last `n` buckets of
    /// `size` seconds ending at `now`, oldest first.
    fn timeline(&self, hours: bool, now: u64) -> Vec<(u64, [u64; 5], u64)> {
        let (ring, size): (&[Bucket], u64) = if hours {
            (&self.hours, 3_600)
        } else {
            (&self.minutes, 60)
        };
        let n = ring.len() as u64;
        let current = now / size;
        (0..n)
            .rev()
            .map(|back| {
                let epoch = current.saturating_sub(back);
                let (c, l) = ring[usize::try_from(epoch % n).unwrap_or(0)]
                    .read(epoch)
                    .unwrap_or_default();
                (epoch * size, c, l)
            })
            .collect()
    }
}

type SeriesShard = RwLock<HashMap<SeriesKey, Arc<Series>>>;

/// Every series, sharded by key.
#[derive(Debug)]
pub struct Analytics {
    shards: Box<[SeriesShard]>,
    hasher: std::collections::hash_map::RandomState,
    series: AtomicUsize,
    consumers: Mutex<HashSet<Arc<str>>>,
    max_consumers: AtomicUsize,
    max_series: AtomicUsize,
    /// Requests counted in an `_other` series because a bound was reached.
    overflowed: AtomicU64,
    consumer_label: Arc<AtomicBool>,
    metrics: Arc<crate::metrics::Metrics>,
}

impl Analytics {
    pub fn new(metrics: Arc<crate::metrics::Metrics>) -> Self {
        let d = ployrix_gateway_config::api_gateway::AnalyticsSettings::default();
        Self {
            shards: (0..SHARDS).map(|_| RwLock::default()).collect(),
            hasher: std::collections::hash_map::RandomState::new(),
            series: AtomicUsize::new(0),
            consumers: Mutex::default(),
            max_consumers: AtomicUsize::new(d.max_consumers as usize),
            max_series: AtomicUsize::new(d.max_series as usize),
            overflowed: AtomicU64::new(0),
            consumer_label: Arc::new(AtomicBool::new(false)),
            metrics,
        }
    }

    /// Takes the document's bounds (series already kept stay).
    pub fn configure(&self, s: &ployrix_gateway_config::api_gateway::AnalyticsSettings) {
        self.max_consumers
            .store(s.max_consumers as usize, Ordering::Relaxed);
        self.max_series
            .store(s.max_series as usize, Ordering::Relaxed);
        self.consumer_label
            .store(s.prometheus_consumer_label, Ordering::Relaxed);
    }

    fn shard(&self, k: &SeriesKey) -> &SeriesShard {
        &self.shards[usize::try_from(self.hasher.hash_one(k) % SHARDS as u64).unwrap_or(0)]
    }

    /// The series of a request: found with a read lock; created (within
    /// the bounds) on first use.
    pub fn series(
        &self,
        route: &Arc<str>,
        consumer: Option<&Arc<str>>,
        key: Option<&Arc<str>>,
    ) -> Arc<Series> {
        let wanted = SeriesKey {
            route: route.clone(),
            consumer: consumer.cloned().unwrap_or_else(|| Arc::from(ANONYMOUS)),
            key: key.cloned(),
        };
        if let Some(s) = self
            .shard(&wanted)
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&wanted)
        {
            return s.clone();
        }
        let tracked = {
            let mut seen = self.consumers.lock().unwrap_or_else(|e| e.into_inner());
            seen.contains(&wanted.consumer)
                || (seen.len() < self.max_consumers.load(Ordering::Relaxed) && {
                    seen.insert(wanted.consumer.clone());
                    true
                })
        };
        let key = if tracked
            && self.series.load(Ordering::Relaxed) < self.max_series.load(Ordering::Relaxed)
        {
            wanted
        } else {
            self.overflowed.fetch_add(1, Ordering::Relaxed);
            SeriesKey {
                route: route.clone(),
                consumer: Arc::from(OTHER),
                key: None,
            }
        };
        let mut shard = self.shard(&key).write().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = shard.get(&key) {
            return s.clone();
        }
        let s = Arc::new(Series::new(
            key.clone(),
            self.metrics.clone(),
            self.consumer_label.clone(),
        ));
        shard.insert(key, s.clone());
        self.series.fetch_add(1, Ordering::Relaxed);
        s
    }

    /// (series, tracked consumers) — for the module's footprint.
    pub fn footprint(&self) -> (usize, usize) {
        (
            self.series.load(Ordering::Relaxed),
            self.consumers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
        )
    }

    fn all(&self) -> Vec<Arc<Series>> {
        self.shards
            .iter()
            .flat_map(|s| {
                s.read()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The answer of `GET /api-gateway/analytics`.
    pub fn query(&self, q: &Query) -> Report {
        self.query_at(q, now_unix())
    }

    fn query_at(&self, q: &Query, now: u64) -> Report {
        let hours = q.window == Window::Day;
        let bucket_seconds = if hours { 3_600 } else { 60 };
        let mut timeline: Vec<Point> = Vec::new();
        let mut rows = Vec::new();
        let mut totals = Totals::default();
        let mut errors: HashMap<u16, u64> = HashMap::new();
        for s in self.all() {
            if q.route.as_deref().is_some_and(|r| r != &*s.key.route)
                || q.consumer.as_deref().is_some_and(|c| c != &*s.key.consumer)
            {
                continue;
            }
            let points = s.timeline(hours, now);
            if timeline.is_empty() {
                timeline = points
                    .iter()
                    .map(|(start, _, _)| Point {
                        start_unix: *start,
                        ..Point::default()
                    })
                    .collect();
            }
            let mut window = [0u64; 5];
            let mut latency_us = 0;
            for (i, (_, c, l)) in points.iter().enumerate() {
                for k in 0..5 {
                    window[k] += c[k];
                    timeline[i].by_class[k] += c[k];
                }
                timeline[i].latency_us += l;
                latency_us += l;
            }
            let requests: u64 = window.iter().sum();
            if requests == 0 {
                continue;
            }
            let top = s.errors.lock().unwrap_or_else(|e| e.into_inner()).clone();
            for (code, n) in &top {
                *errors.entry(*code).or_default() += n;
            }
            totals.add(&window, latency_us);
            rows.push(Row {
                route: s.key.route.to_string(),
                consumer: s.key.consumer.to_string(),
                key_id: s.key.key.as_deref().map(str::to_owned),
                requests,
                by_class: Classes::from(window),
                errors: window[3] + window[4],
                latency_avg_ms: avg_ms(latency_us, requests),
                latency_ms: Percentiles {
                    p50: s.percentile(0.5),
                    p95: s.percentile(0.95),
                    p99: s.percentile(0.99),
                },
                lifetime: Classes::from(s.totals()),
                top_errors: top_errors(top.into_iter()),
            });
        }
        rows.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.route.cmp(&b.route)));
        let matched = rows.len();
        rows.truncate(q.limit);
        for p in &mut timeline {
            let n: u64 = p.by_class.iter().sum();
            p.requests = n;
            p.errors = p.by_class[3] + p.by_class[4];
            p.latency_avg_ms = avg_ms(p.latency_us, n);
        }
        Report {
            window: q.window.name(),
            bucket_seconds,
            now_unix: now,
            totals,
            timeline,
            matched,
            series: rows,
            top_errors: top_errors(errors.into_iter()),
            tracked_series: self.series.load(Ordering::Relaxed),
            max_series: self.max_series.load(Ordering::Relaxed),
            tracked_consumers: self.footprint().1,
            max_consumers: self.max_consumers.load(Ordering::Relaxed),
            overflowed_requests: self.overflowed.load(Ordering::Relaxed),
        }
    }
}

fn avg_ms(us: u64, n: u64) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    (n > 0).then(|| (us as f64 / n as f64 / 1_000.0 * 100.0).round() / 100.0)
}

fn top_errors(it: impl Iterator<Item = (u16, u64)>) -> Vec<ErrorCount> {
    let mut v: Vec<ErrorCount> = it
        .map(|(status, count)| ErrorCount { status, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.status.cmp(&b.status)));
    v.truncate(10);
    v
}

/// The window an analytics query covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// The last hour, by minute.
    Hour,
    /// The last day, by hour.
    Day,
}

impl Window {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "1h" => Some(Self::Hour),
            "24h" => Some(Self::Day),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::Day => "24h",
        }
    }
}

/// Most rows answered.
pub const MAX_ROWS: usize = 500;

#[derive(Debug, Clone)]
pub struct Query {
    pub window: Window,
    pub route: Option<String>,
    pub consumer: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct Classes {
    #[serde(rename = "1xx")]
    pub c1: u64,
    #[serde(rename = "2xx")]
    pub c2: u64,
    #[serde(rename = "3xx")]
    pub c3: u64,
    #[serde(rename = "4xx")]
    pub c4: u64,
    #[serde(rename = "5xx")]
    pub c5: u64,
}

impl From<[u64; 5]> for Classes {
    fn from(c: [u64; 5]) -> Self {
        Self {
            c1: c[0],
            c2: c[1],
            c3: c[2],
            c4: c[3],
            c5: c[4],
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Totals {
    pub requests: u64,
    pub errors: u64,
    pub by_class: Classes,
    pub latency_avg_ms: Option<f64>,
    #[serde(skip)]
    latency_us: u64,
}

impl Totals {
    fn add(&mut self, c: &[u64; 5], latency_us: u64) {
        let n: u64 = c.iter().sum();
        self.requests += n;
        self.errors += c[3] + c[4];
        self.by_class.c1 += c[0];
        self.by_class.c2 += c[1];
        self.by_class.c3 += c[2];
        self.by_class.c4 += c[3];
        self.by_class.c5 += c[4];
        self.latency_us += latency_us;
        self.latency_avg_ms = avg_ms(self.latency_us, self.requests);
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Point {
    pub start_unix: u64,
    pub requests: u64,
    pub errors: u64,
    pub by_class: [u64; 5],
    pub latency_avg_ms: Option<f64>,
    #[serde(skip)]
    latency_us: u64,
}

#[derive(Debug, Serialize)]
pub struct Percentiles {
    pub p50: Option<u64>,
    pub p95: Option<u64>,
    pub p99: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ErrorCount {
    /// 0 stands for statuses beyond the kept ones.
    pub status: u16,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub route: String,
    pub consumer: String,
    pub key_id: Option<String>,
    pub requests: u64,
    pub errors: u64,
    pub by_class: Classes,
    pub latency_avg_ms: Option<f64>,
    /// Upper bounds of the latency buckets over the series' life.
    pub latency_ms: Percentiles,
    /// Requests by class over the series' life.
    pub lifetime: Classes,
    pub top_errors: Vec<ErrorCount>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub window: &'static str,
    pub bucket_seconds: u64,
    pub now_unix: u64,
    pub totals: Totals,
    pub timeline: Vec<Point>,
    /// Series with requests in the window (before `limit`).
    pub matched: usize,
    pub series: Vec<Row>,
    pub top_errors: Vec<ErrorCount>,
    pub tracked_series: usize,
    pub max_series: usize,
    pub tracked_consumers: usize,
    pub max_consumers: usize,
    pub overflowed_requests: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn analytics(max_consumers: u32, max_series: u32) -> Analytics {
        let a = Analytics::new(Arc::new(crate::metrics::Metrics::new()));
        a.configure(&ployrix_gateway_config::api_gateway::AnalyticsSettings {
            max_consumers,
            max_series,
            prometheus_consumer_label: true,
        });
        a
    }

    fn q(window: Window) -> Query {
        Query {
            window,
            route: None,
            consumer: None,
            limit: MAX_ROWS,
        }
    }

    #[test]
    fn requests_are_counted_by_series_class_window_and_error() {
        let a = analytics(10, 100);
        let (r, c, k) = (Arc::from("orders"), Arc::from("acme"), Arc::from("0123"));
        let t = 1_797_157_230;
        let s = a.series(&r, Some(&c), Some(&k));
        for _ in 0..3 {
            s.record_at(200, Duration::from_millis(3), t);
        }
        s.record_at(429, Duration::from_millis(1), t);
        s.record_at(503, Duration::from_millis(40), t - 120);
        a.series(&r, None, None)
            .record_at(401, Duration::from_micros(10), t);
        let rep = a.query_at(&q(Window::Hour), t);
        assert_eq!(rep.totals.requests, 6);
        assert_eq!(rep.totals.errors, 3);
        assert_eq!(rep.series.len(), 2);
        let acme = &rep.series[0];
        assert_eq!(
            (acme.consumer.as_str(), acme.key_id.as_deref()),
            ("acme", Some("0123"))
        );
        assert_eq!(acme.requests, 5);
        assert_eq!(acme.by_class.c2, 3);
        assert_eq!(acme.latency_ms.p50, Some(5));
        assert_eq!(acme.top_errors.len(), 2);
        assert_eq!(rep.series[1].consumer, ANONYMOUS);
        assert_eq!(rep.timeline.len(), 60);
        assert_eq!(rep.timeline[59].requests, 5);
        assert_eq!(rep.timeline[57].requests, 1);
        // An hour later the minute window is empty, the day still has it.
        assert_eq!(a.query_at(&q(Window::Hour), t + 3_700).totals.requests, 0);
        assert_eq!(a.query_at(&q(Window::Day), t + 3_700).totals.requests, 6);
        let only = a.query_at(
            &Query {
                consumer: Some("acme".into()),
                ..q(Window::Hour)
            },
            t,
        );
        assert_eq!(only.totals.requests, 5);
        // The opted-in Prometheus series exists for the tracked consumer.
        let text = a.metrics.encode();
        assert!(
            text.contains("gateway_api_consumer_requests_total{route=\"orders\",consumer=\"acme\",code=\"2xx\"} 3"),
            "{text}"
        );
    }

    #[test]
    fn consumers_and_series_are_bounded() {
        let a = analytics(10, 100);
        let r: Arc<str> = Arc::from("r");
        for i in 0..50 {
            let c: Arc<str> = Arc::from(format!("c{i}"));
            a.series(&r, Some(&c), None).record(200, Duration::ZERO);
        }
        let (series, consumers) = a.footprint();
        assert_eq!(consumers, 10);
        assert_eq!(series, 11, "ten consumers and the route's _other");
        let rep = a.query(&q(Window::Hour));
        let other = rep.series.iter().find(|s| s.consumer == OTHER).unwrap();
        assert_eq!(other.requests, 40);
        assert_eq!(rep.overflowed_requests, 40);
        // Series bound: keys of tracked consumers beyond max_series.
        let b = analytics(10_000, 100);
        for i in 0..500 {
            let c: Arc<str> = Arc::from("c");
            let k: Arc<str> = Arc::from(format!("k{i}"));
            b.series(&r, Some(&c), Some(&k));
        }
        assert_eq!(b.footprint().0, 101);
    }

    #[test]
    fn many_error_codes_fold_into_other() {
        let a = analytics(10, 100);
        let r: Arc<str> = Arc::from("r");
        let s = a.series(&r, None, None);
        for code in 400..450u16 {
            s.record(code, Duration::ZERO);
        }
        assert_eq!(s.errors.lock().unwrap().len(), MAX_ERROR_CODES);
        assert_eq!(
            s.errors.lock().unwrap().iter().map(|(_, n)| n).sum::<u64>(),
            50
        );
    }
}
