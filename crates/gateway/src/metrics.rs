//! Prometheus metrics.
//!
//! Label values come only from configuration (listener names, route ids,
//! upstream ids, target addresses) and fixed sets (status class, error
//! kind), never from request data, so cardinality is bounded by the
//! configuration. Per-route handles are resolved when a snapshot is
//! compiled; the request path only increments atomics.

use crate::endpoint::EndpointAddr;
use crate::log_queue::Lost;
use prometheus_client::encoding::{EncodeLabelSet, EncodeMetric, MetricEncoder, NoLabelSet};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::{MetricType, TypedMetric};
use prometheus_client::registry::Registry;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RequestLabels {
    listener: String,
    route: String,
    code: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RouteLabels {
    listener: String,
    route: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct UpstreamErrorLabels {
    upstream: String,
    kind: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TargetLabels {
    upstream: String,
    target: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CertificateLabels {
    certificate: String,
}

/// What the ACME task reports per certificate.
#[derive(Debug, Clone)]
pub struct AcmeGauge {
    pub name: String,
    /// `not_after` of the stored certificate (Unix seconds).
    pub not_after_unix: Option<u64>,
    pub failing: bool,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ListenerLabels {
    listener: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TcpLabels {
    listener: String,
    route: String,
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DatagramLabels {
    listener: String,
    kind: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct KindLabels {
    kind: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RouteOutcomeLabels {
    route: String,
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ResultLabels {
    result: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CountryLabels {
    route: String,
    country: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AsnLabels {
    route: String,
    asn: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ListLabels {
    list: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ConsumerLabels {
    route: String,
    consumer: String,
    code: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RefusalLabels {
    route: String,
    reason: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct LogLabels {
    log: &'static str,
    reason: &'static str,
}

const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

const LATENCY_BASE_NS: u64 = 500_000;
const LATENCY_BOUNDS: [f64; 17] = [
    0.0005, 0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048,
    4.096, 8.192, 16.384, 32.768,
];
const HIST_BUCKETS: usize = LATENCY_BOUNDS.len() + 1;
const HIST_SHARDS: usize = 4;

#[repr(align(64))]
#[derive(Debug, Default)]
struct HistShard {
    sum_nanos: AtomicU64,
    extra_sum_bits: AtomicU64,
    buckets: [AtomicU64; HIST_BUCKETS],
}

fn current_hist_shard() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT.fetch_add(1, Ordering::Relaxed) % HIST_SHARDS;
    }
    SHARD.with(|s| *s)
}

/// A count written on the request path by every thread that serves
/// connections: each thread adds to a line of its own (the histogram's
/// shards), so that no cache line is passed between cores per request.
/// Summed when read.
#[derive(Debug, Default)]
pub struct ShardedCounter([CountShard; HIST_SHARDS]);

#[repr(align(64))]
#[derive(Debug, Default)]
struct CountShard(AtomicU64);

impl ShardedCounter {
    #[inline]
    pub(crate) fn inc(&self) {
        self.0[current_hist_shard()]
            .0
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.iter().map(|s| s.0.load(Ordering::Relaxed)).sum()
    }
}

/// Lock-free, cache-line-sharded OpenMetrics latency histogram replacing
/// `prometheus_client::metrics::histogram::Histogram` (which wraps an
/// `Arc<parking_lot::Mutex<Inner>>` locked on every request).
#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    /// Made by the first request that needs one: most routes of a large
    /// document see none, and four shards are 768 bytes.
    shards: Arc<[std::sync::OnceLock<Box<HistShard>>; HIST_SHARDS]>,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            shards: Arc::default(),
        }
    }

    #[inline]
    fn shard(&self) -> &HistShard {
        self.shards[current_hist_shard()].get_or_init(Box::default)
    }

    #[inline]
    pub fn observe_duration(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let idx = if nanos <= LATENCY_BASE_NS {
            0
        } else {
            let q = (nanos - 1) / LATENCY_BASE_NS;
            ((64 - q.leading_zeros()) as usize).min(HIST_BUCKETS - 1)
        };
        let shard = self.shard();
        shard.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        shard.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe(&self, v: f64) {
        let shard = self.shard();
        let idx = if v.is_nan() {
            HIST_BUCKETS - 1
        } else {
            LATENCY_BOUNDS.partition_point(|&b| b < v)
        };
        shard.buckets[idx].fetch_add(1, Ordering::Relaxed);
        let mut cur = shard.extra_sum_bits.load(Ordering::Relaxed);
        loop {
            let next = (f64::from_bits(cur) + v).to_bits();
            match shard.extra_sum_bits.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

impl TypedMetric for LatencyHistogram {
    const TYPE: MetricType = MetricType::Histogram;
}

impl EncodeMetric for LatencyHistogram {
    fn encode(&self, mut encoder: MetricEncoder) -> Result<(), std::fmt::Error> {
        let mut counts = [0u64; HIST_BUCKETS];
        let mut total_nanos = 0u128;
        let mut extra_sum = 0.0f64;
        for shard in self.shards.iter().filter_map(|s| s.get()) {
            total_nanos += u128::from(shard.sum_nanos.load(Ordering::Relaxed));
            extra_sum += f64::from_bits(shard.extra_sum_bits.load(Ordering::Relaxed));
            for (dst, src) in counts.iter_mut().zip(shard.buckets.iter()) {
                *dst += src.load(Ordering::Relaxed);
            }
        }
        let mut pairs = [(0.0f64, 0u64); HIST_BUCKETS];
        let mut total_count = 0u64;
        for (i, &c) in counts.iter().enumerate() {
            let bound = if i < LATENCY_BOUNDS.len() {
                LATENCY_BOUNDS[i]
            } else {
                f64::INFINITY
            };
            pairs[i] = (bound, c);
            total_count += c;
        }
        let sum = (total_nanos as f64) * 1e-9 + extra_sum;
        encoder.encode_histogram::<NoLabelSet>(sum, total_count, &pairs, None)
    }

    fn metric_type(&self) -> MetricType {
        Self::TYPE
    }
}

/// Counters of one route on one listener, resolved ahead of time.
#[derive(Debug, Clone)]
pub struct RouteMetrics {
    by_class: [Counter; 5],
    duration: LatencyHistogram,
}

impl RouteMetrics {
    pub fn observe(&self, status: http::StatusCode, seconds: f64) {
        let class = usize::from(status.as_u16() / 100).clamp(1, 5) - 1;
        self.by_class[class].inc();
        self.duration.observe(seconds);
    }

    #[inline]
    pub fn observe_duration(&self, status: http::StatusCode, elapsed: Duration) {
        let class = usize::from(status.as_u16() / 100).clamp(1, 5) - 1;
        self.by_class[class].inc();
        self.duration.observe_duration(elapsed);
    }
}

#[derive(Debug, Clone, Copy)]
pub enum UpstreamError {
    Connect,
    Timeout,
    /// The request's total budget across attempts ran out.
    TotalTimeout,
    Protocol,
    NoHealthyTarget,
}

impl UpstreamError {
    fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::TotalTimeout => "total_timeout",
            Self::Protocol => "protocol",
            Self::NoHealthyTarget => "no_healthy_target",
        }
    }
}

#[derive(Debug)]
pub struct Metrics {
    registry: Mutex<Registry>,
    requests: Family<RequestLabels, Counter>,
    duration: Family<RouteLabels, LatencyHistogram, fn() -> LatencyHistogram>,
    upstream_errors: Family<UpstreamErrorLabels, Counter>,
    retries: Family<RouteOutcomeLabels, Counter>,
    mirrors: Family<RouteOutcomeLabels, Counter>,
    forward_auth: Family<RouteOutcomeLabels, Counter>,
    target_healthy: Family<TargetLabels, Gauge>,
    connections: Family<ListenerLabels, Gauge>,
    tls_failures: Family<ListenerLabels, Counter>,
    tcp_connections: Family<TcpLabels, Counter>,
    udp_sessions: Family<TcpLabels, Counter>,
    udp_datagrams: Family<DatagramLabels, Counter>,
    client_limited: Family<KindLabels, Counter>,
    overloaded: Family<KindLabels, Counter>,
    malformed: Family<KindLabels, Counter>,
    country_blocked: Family<CountryLabels, Counter>,
    asn_blocked: Family<AsnLabels, Counter>,
    blocklist_refused: Family<ListLabels, Counter>,
    cache_results: Family<KindLabels, Counter>,
    cache_purges: Family<KindLabels, Counter>,
    cache_warm: Family<ResultLabels, Counter>,
    reloads: Family<ResultLabels, Counter>,
    generation: Gauge,
    memory_shedding: Gauge,
    memory_used: Gauge,
    memory_limit: Gauge,
    acme_expiry: Family<CertificateLabels, Gauge>,
    acme_failing: Family<CertificateLabels, Gauge>,
    cert_file_reloads: Family<ResultLabels, Counter>,
    cert_file_failing: Family<CertificateLabels, Gauge>,
    api_consumer_requests: Family<ConsumerLabels, Counter>,
    api_refusals: Family<RefusalLabels, Counter>,
    log_lines_lost: Family<LogLabels, Counter>,
    /// Who counts them: the logs, which know no metrics.
    logs: Mutex<Vec<(&'static str, Arc<Lost>)>>,
}

fn latency_histogram() -> LatencyHistogram {
    // 0.5 ms .. ~33 s.
    LatencyHistogram::new()
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let m = Self {
            registry: Mutex::new(Registry::with_prefix("gateway")),
            requests: Family::default(),
            duration: Family::new_with_constructor(latency_histogram),
            upstream_errors: Family::default(),
            retries: Family::default(),
            mirrors: Family::default(),
            forward_auth: Family::default(),
            target_healthy: Family::default(),
            connections: Family::default(),
            tls_failures: Family::default(),
            tcp_connections: Family::default(),
            udp_sessions: Family::default(),
            udp_datagrams: Family::default(),
            client_limited: Family::default(),
            overloaded: Family::default(),
            malformed: Family::default(),
            country_blocked: Family::default(),
            asn_blocked: Family::default(),
            blocklist_refused: Family::default(),
            cache_results: Family::default(),
            cache_purges: Family::default(),
            cache_warm: Family::default(),
            reloads: Family::default(),
            generation: Gauge::default(),
            memory_shedding: Gauge::default(),
            memory_used: Gauge::default(),
            memory_limit: Gauge::default(),
            acme_expiry: Family::default(),
            acme_failing: Family::default(),
            cert_file_reloads: Family::default(),
            cert_file_failing: Family::default(),
            api_consumer_requests: Family::default(),
            api_refusals: Family::default(),
            log_lines_lost: Family::default(),
            logs: Mutex::default(),
        };
        {
            let mut r = m
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            r.register(
                "requests",
                "HTTP requests by listener, route and status class",
                m.requests.clone(),
            );
            r.register(
                "request_duration_seconds",
                "Time from request headers to response headers",
                m.duration.clone(),
            );
            r.register(
                "upstream_errors",
                "Failed upstream attempts by kind",
                m.upstream_errors.clone(),
            );
            r.register(
                "retries",
                "Retried upstream attempts by route and reason (connect, timeout, status), and retries refused by the route's budget (budget_exhausted)",
                m.retries.clone(),
            );
            r.register(
                "forward_auth_requests",
                "Requests a route's sign-in service was asked about, by route and outcome (allowed, refused, failed, timeout, busy)",
                m.forward_auth.clone(),
            );
            r.register(
                "mirror_requests",
                "Mirrored request copies by route and outcome (sent, failed, timeout, dropped_busy, skipped)",
                m.mirrors.clone(),
            );
            r.register(
                "upstream_target_healthy",
                "1 when a target passes its health check",
                m.target_healthy.clone(),
            );
            r.register(
                "connections_active",
                "Open client connections",
                m.connections.clone(),
            );
            r.register(
                "tcp_connections",
                "Connections on tcp listeners by route and outcome",
                m.tcp_connections.clone(),
            );
            r.register(
                "udp_sessions",
                "Clients of udp listeners by route and outcome",
                m.udp_sessions.clone(),
            );
            r.register(
                "udp_datagrams",
                "Datagrams of udp listeners: received from clients, sent to them, dropped",
                m.udp_datagrams.clone(),
            );
            r.register(
                "tls_handshake_failures",
                "Failed or timed out TLS handshakes",
                m.tls_failures.clone(),
            );
            r.register(
                "client_limit_rejections",
                "Connections closed and requests refused by per-client limits",
                m.client_limited.clone(),
            );
            r.register(
                "overload_rejections",
                "Requests refused by overload protection, by kind (route_in_flight, route_queue_timeout, ...)",
                m.overloaded.clone(),
            );
            r.register(
                "malformed_requests",
                "Unparseable requests answered with the error page, by status (400, 414, 431)",
                m.malformed.clone(),
            );
            r.register(
                "country_blocked_requests",
                "Requests refused by a route's countries filter, by route and country (ISO code, or unknown)",
                m.country_blocked.clone(),
            );
            r.register(
                "asn_blocked_requests",
                "Requests refused by a route's asn filter, by route and AS number (one the route denies, other, or unknown)",
                m.asn_blocked.clone(),
            );
            r.register(
                "blocklist_refused",
                "Requests and TCP connections refused by the blocklist, by list (a source, addresses or asns)",
                m.blocklist_refused.clone(),
            );
            r.register(
                "cache_results",
                "Requests on cached routes by cache outcome (HIT, STALE, MISS, BYPASS, REVALIDATED)",
                m.cache_results.clone(),
            );
            r.register(
                "cache_purges",
                "Cache purges by source (admin, upstream, deferred)",
                m.cache_purges.clone(),
            );
            r.register(
                "cache_warm",
                "Pages the gateway fetched to fill the cache, by result (warmed, skipped, failed, refreshed)",
                m.cache_warm.clone(),
            );
            r.register(
                "config_reloads",
                "Configuration apply attempts by result",
                m.reloads.clone(),
            );
            r.register(
                "acme_certificate_not_after_seconds",
                "Expiry of each ACME certificate in storage (Unix seconds)",
                m.acme_expiry.clone(),
            );
            r.register(
                "acme_certificate_failing",
                "1 while the last request for an ACME certificate failed",
                m.acme_failing.clone(),
            );
            r.register(
                "certificate_file_reloads",
                "Changed certificate files picked up by the file watch, by result (reloaded, refused)",
                m.cert_file_reloads.clone(),
            );
            r.register(
                "certificate_file_failing",
                "1 while a certificate's changed files are refused and the previous certificate is served",
                m.cert_file_failing.clone(),
            );
            r.register(
                "api_consumer_requests",
                "Requests on API routes by route, consumer and status class (only with api_gateway.analytics.prometheus_consumer_label; consumers beyond the tracked ones are _other)",
                m.api_consumer_requests.clone(),
            );
            r.register(
                "api_refusals",
                "Requests refused by API authentication, rate limits and quotas, by route and reason (unauthorized, forbidden, unavailable, rate_limited, quota_exceeded)",
                m.api_refusals.clone(),
            );
            r.register(
                "log_lines_lost",
                "Lines missing from the access log file or the process log, by reason (queue_full: more came than could be written, write_failed: the disk took none)",
                m.log_lines_lost.clone(),
            );
            r.register(
                "memory_shedding",
                "1 while new requests are refused for memory (limits.memory_shedding)",
                m.memory_shedding.clone(),
            );
            r.register(
                "memory_used_bytes",
                "Memory in use at the last sample of memory shedding",
                m.memory_used.clone(),
            );
            r.register(
                "memory_limit_bytes",
                "Memory limit memory shedding measures against",
                m.memory_limit.clone(),
            );
            r.register(
                "config_generation",
                "Generation of the live configuration snapshot",
                m.generation.clone(),
            );
        }
        m
    }

    pub fn route(&self, listener: &str, route: &str) -> RouteMetrics {
        let by_class = CLASSES.map(|code| {
            self.requests
                .get_or_create(&RequestLabels {
                    listener: listener.to_owned(),
                    route: route.to_owned(),
                    code,
                })
                .clone()
        });
        let duration = self
            .duration
            .get_or_create(&RouteLabels {
                listener: listener.to_owned(),
                route: route.to_owned(),
            })
            .clone();
        RouteMetrics { by_class, duration }
    }

    /// The counter for a route's retries with `outcome`.
    pub fn retry_counter(&self, route: &str, outcome: &'static str) -> Counter {
        self.retries
            .get_or_create(&RouteOutcomeLabels {
                route: route.to_owned(),
                outcome,
            })
            .clone()
    }

    /// The counter for a route's `forward_auth` questions with `outcome`.
    pub fn forward_auth_counter(&self, route: &str, outcome: &'static str) -> Counter {
        self.forward_auth
            .get_or_create(&RouteOutcomeLabels {
                route: route.to_owned(),
                outcome,
            })
            .clone()
    }

    /// The counter for a route's mirror copies with `outcome`.
    pub fn mirror_counter(&self, route: &str, outcome: &'static str) -> Counter {
        self.mirrors
            .get_or_create(&RouteOutcomeLabels {
                route: route.to_owned(),
                outcome,
            })
            .clone()
    }

    pub fn upstream_error(&self, upstream: &str, kind: UpstreamError) {
        self.upstream_errors
            .get_or_create(&UpstreamErrorLabels {
                upstream: upstream.to_owned(),
                kind: kind.label(),
            })
            .inc();
    }

    pub fn set_target_health(&self, upstream: &str, target: &EndpointAddr, healthy: bool) {
        self.target_healthy
            .get_or_create(&TargetLabels {
                upstream: upstream.to_owned(),
                target: target.to_string(),
            })
            .set(i64::from(healthy));
    }

    pub fn forget_target(&self, upstream: &str, target: &EndpointAddr) {
        self.target_healthy.remove(&TargetLabels {
            upstream: upstream.to_owned(),
            target: target.to_string(),
        });
    }

    pub fn connections(&self, listener: &str) -> Gauge {
        self.connections
            .get_or_create(&ListenerLabels {
                listener: listener.to_owned(),
            })
            .clone()
    }

    pub fn cache_result(&self, kind: &'static str) {
        self.cache_results.get_or_create(&KindLabels { kind }).inc();
    }

    /// `result`: `warmed` (stored), `skipped` (already cached or not
    /// cacheable), `failed`, `refreshed` (renewed after a soft purge).
    pub fn cache_warm(&self, result: &'static str) {
        self.cache_warm
            .get_or_create(&ResultLabels { result })
            .inc();
    }

    pub fn cache_purge(&self, source: &'static str) {
        self.cache_purges
            .get_or_create(&KindLabels { kind: source })
            .inc();
    }

    /// `kind`: the status answered (`400`, `414`, `431`).
    pub fn malformed_request(&self, kind: &'static str) {
        self.malformed.get_or_create(&KindLabels { kind }).inc();
    }

    /// A request refused by `countries`. The label is the two-letter code
    /// from the database (at most 26 x 26 values) or `unknown`.
    pub fn country_blocked(&self, route: &str, country: Option<[u8; 2]>) {
        let country = match country {
            Some(c) if c.iter().all(u8::is_ascii_uppercase) => {
                String::from_utf8_lossy(&c).into_owned()
            }
            _ => "unknown".to_owned(),
        };
        self.country_blocked
            .get_or_create(&CountryLabels {
                route: route.to_owned(),
                country,
            })
            .inc();
    }

    /// A request refused by `asn`: `denied` when the route names the
    /// number, which bounds the label's values.
    pub fn asn_blocked(&self, route: &str, known: bool, denied: Option<u32>) {
        self.asn_blocked
            .get_or_create(&AsnLabels {
                route: route.to_owned(),
                asn: match denied {
                    Some(n) => n.to_string(),
                    None if known => "other".to_owned(),
                    None => "unknown".to_owned(),
                },
            })
            .inc();
    }

    /// `list`: a source of the document, `addresses` or `asns`.
    pub fn blocklist_refused(&self, list: &str) {
        self.blocklist_refused
            .get_or_create(&ListLabels {
                list: list.to_owned(),
            })
            .inc();
    }

    /// The per-class counters of one API series (the consumer label is
    /// opt-in and bounded by the analytics' tracked consumers).
    pub fn api_consumer_counters(&self, route: &str, consumer: &str) -> [Counter; 5] {
        CLASSES.map(|code| {
            self.api_consumer_requests
                .get_or_create(&ConsumerLabels {
                    route: route.to_owned(),
                    consumer: consumer.to_owned(),
                    code,
                })
                .clone()
        })
    }

    /// A request an API route refused; `reason` is one of a fixed set.
    pub fn api_refused(&self, route: &str, reason: &'static str) {
        self.api_refusals
            .get_or_create(&RefusalLabels {
                route: route.to_owned(),
                reason,
            })
            .inc();
    }

    pub fn client_limited(&self, kind: &'static str) {
        self.client_limited
            .get_or_create(&KindLabels { kind })
            .inc();
    }

    /// The last memory sample (memory shedding).
    pub fn memory(&self, used: u64, limit: u64) {
        self.memory_used
            .set(i64::try_from(used).unwrap_or(i64::MAX));
        self.memory_limit
            .set(i64::try_from(limit).unwrap_or(i64::MAX));
    }

    /// Whether memory shedding refuses requests now.
    pub fn memory_shedding(&self, on: bool) {
        self.memory_shedding.set(i64::from(on));
    }

    /// Counts a request refused by an overload protection.
    pub fn overloaded(&self, kind: &'static str) {
        self.overloaded.get_or_create(&KindLabels { kind }).inc();
    }

    /// Counts a new client of a udp listener: `outcome` is `forwarded`,
    /// `no_route`, `blocked`, `overloaded`, `no_target`, or `loop` when a
    /// target is the gateway itself; `replaced` when a limit made one give
    /// its place to a newer one.
    pub fn udp_session(&self, listener: &str, route: &str, outcome: &'static str) {
        self.udp_sessions
            .get_or_create(&TcpLabels {
                listener: listener.to_owned(),
                route: route.to_owned(),
                outcome,
            })
            .inc();
    }

    pub fn udp_datagrams(&self, listener: &str, kind: &'static str) -> Counter {
        self.udp_datagrams
            .get_or_create(&DatagramLabels {
                listener: listener.to_owned(),
                kind,
            })
            .clone()
    }

    /// Counts a connection on a tcp listener: `outcome` is `forwarded`,
    /// `no_route`, `bad_hello`, `tls_failed`, `blocked`, `overloaded` or
    /// `no_target`.
    pub fn tcp_connection(&self, listener: &str, route: &str, outcome: &'static str) {
        self.tcp_connections
            .get_or_create(&TcpLabels {
                listener: listener.to_owned(),
                route: route.to_owned(),
                outcome,
            })
            .inc();
    }

    pub fn tls_failures(&self, listener: &str) -> Counter {
        self.tls_failures
            .get_or_create(&ListenerLabels {
                listener: listener.to_owned(),
            })
            .clone()
    }

    /// Replaces the ACME series with `certs` (certificates no longer in the
    /// document disappear).
    pub fn set_acme(&self, certs: &[AcmeGauge]) {
        self.acme_expiry.clear();
        self.acme_failing.clear();
        for c in certs {
            let labels = CertificateLabels {
                certificate: c.name.clone(),
            };
            if let Some(t) = c.not_after_unix {
                self.acme_expiry
                    .get_or_create(&labels)
                    .set(i64::try_from(t).unwrap_or(i64::MAX));
            }
            self.acme_failing
                .get_or_create(&labels)
                .set(i64::from(c.failing));
        }
    }

    /// One changed certificate pair found by the file watch.
    pub fn cert_file_reload(&self, ok: bool) {
        self.cert_file_reloads
            .get_or_create(&ResultLabels {
                result: if ok { "reloaded" } else { "refused" },
            })
            .inc();
    }

    /// The certificates whose changed files are refused now.
    pub fn set_cert_file_failing(&self, names: &[&str]) {
        self.cert_file_failing.clear();
        for n in names {
            self.cert_file_failing
                .get_or_create(&CertificateLabels {
                    certificate: (*n).to_owned(),
                })
                .set(1);
        }
    }

    pub fn reload(&self, ok: bool, generation: u64) {
        self.reloads
            .get_or_create(&ResultLabels {
                result: if ok { "applied" } else { "rejected" },
            })
            .inc();
        if ok {
            self.generation
                .set(i64::try_from(generation).unwrap_or(i64::MAX));
        }
    }

    /// Counts the lines `log` loses from now on.
    pub(crate) fn watch_log(&self, log: &'static str, lost: &Arc<Lost>) {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((log, lost.clone()));
    }

    /// Text exposition format.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (log, lost) in self
            .logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            for (reason, lines) in lost.by_reason() {
                self.log_lines_lost
                    .get_or_create(&LogLabels { log, reason })
                    .inner()
                    .store(lines, Ordering::Relaxed);
            }
        }
        let r = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if prometheus_client::encoding::text::encode(&mut out, &r).is_err() {
            out.clear();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};

    #[test]
    fn latency_histogram_matches_prometheus_client_buckets_and_encoding() {
        let expected_bounds: Vec<f64> = exponential_buckets(0.0005, 2.0, 17).collect();
        assert_eq!(expected_bounds, LATENCY_BOUNDS);

        let samples_ns: &[u64] = &[
            0,
            250_000,
            500_000,
            500_001,
            1_000_000,
            1_000_001,
            2_000_000,
            15_999_999,
            16_000_000,
            16_000_001,
            1_024_000_000,
            32_768_000_000,
            32_768_000_001,
            60_000_000_000,
        ];

        let fast = LatencyHistogram::new();
        let reference = Histogram::new(exponential_buckets(0.0005, 2.0, 17));
        for &ns in samples_ns {
            let d = Duration::from_nanos(ns);
            fast.observe_duration(d);
            reference.observe(d.as_secs_f64());
        }

        let mut reg_fast = Registry::with_prefix("test");
        reg_fast.register("lat", "help", fast);
        let mut out_fast = String::new();
        prometheus_client::encoding::text::encode(&mut out_fast, &reg_fast).expect("encode fast");

        let mut reg_ref = Registry::with_prefix("test");
        reg_ref.register("lat", "help", reference);
        let mut out_ref = String::new();
        prometheus_client::encoding::text::encode(&mut out_ref, &reg_ref).expect("encode ref");

        // Compare every line except _sum (where integer nanosecond accumulation
        // avoids IEEE-754 drift and agrees within 1e-9).
        let fast_lines: Vec<&str> = out_fast.lines().collect();
        let ref_lines: Vec<&str> = out_ref.lines().collect();
        assert_eq!(fast_lines.len(), ref_lines.len());
        for (fl, rl) in fast_lines.iter().zip(ref_lines.iter()) {
            if let (Some(fs), Some(rs)) = (
                fl.strip_prefix("test_lat_sum "),
                rl.strip_prefix("test_lat_sum "),
            ) {
                let fv: f64 = fs.parse().expect("fast sum");
                let rv: f64 = rs.parse().expect("ref sum");
                assert!((fv - rv).abs() < 1e-9, "sum mismatch: {fv} vs {rv}");
            } else {
                assert_eq!(fl, rl);
            }
        }
    }
}
