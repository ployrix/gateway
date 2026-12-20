//! AI usage analytics: requests, tokens and estimated cost per (tenant,
//! consumer, key, model, provider, upstream model), in 48 hourly and 62
//! daily buckets plus totals since the process started. Bounded: at most
//! `max_series` series, later ones are counted in one `_other` series.
//! Kept in memory, per node; never a prompt or an answer.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const HOURS: usize = 48;
const DAYS: usize = 62;
/// Rows answered at most.
pub const MAX_ROWS: usize = 500;
const OTHER: &str = "_other";

/// Who and what a call was.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SeriesKey {
    pub tenant: Arc<str>,
    pub consumer: Arc<str>,
    pub key: Arc<str>,
    pub model: Arc<str>,
    pub provider: Arc<str>,
    pub upstream: Arc<str>,
}

impl SeriesKey {
    fn other() -> Self {
        let o: Arc<str> = OTHER.into();
        Self {
            tenant: o.clone(),
            consumer: o.clone(),
            key: o.clone(),
            model: o.clone(),
            provider: o.clone(),
            upstream: o,
        }
    }
}

/// One finished call.
#[derive(Debug, Clone, Copy, Default)]
pub struct Call {
    pub error: bool,
    pub prompt: u64,
    pub completion: u64,
    pub cached: u64,
    pub reasoning: u64,
    /// Tokens were estimated (the provider reported none).
    pub estimated: bool,
    pub cost_nanos: u64,
    /// The model had no price: `cost_nanos` is 0 and says nothing.
    pub unpriced: bool,
    pub latency_ms: u64,
    /// Time to the first streamed byte (streams only).
    pub ttft_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Bucket {
    #[serde(skip)]
    at: u32,
    requests: u64,
    errors: u64,
    prompt: u64,
    completion: u64,
    cost_nanos: u64,
}

impl Bucket {
    fn add(&mut self, c: &Call) {
        self.requests += 1;
        self.errors += u64::from(c.error);
        self.prompt = self.prompt.saturating_add(c.prompt);
        self.completion = self.completion.saturating_add(c.completion);
        self.cost_nanos = self.cost_nanos.saturating_add(c.cost_nanos);
    }
}

#[derive(Debug, Clone)]
struct Series {
    hours: [Bucket; HOURS],
    days: [Bucket; DAYS],
    total: Bucket,
    cached: u64,
    reasoning: u64,
    estimated: u64,
    unpriced: u64,
    latency_ms: u64,
    ttft_ms: u64,
    ttft_n: u64,
}

impl Default for Series {
    fn default() -> Self {
        Self {
            hours: [Bucket::default(); HOURS],
            days: [Bucket::default(); DAYS],
            total: Bucket::default(),
            cached: 0,
            reasoning: 0,
            estimated: 0,
            unpriced: 0,
            latency_ms: 0,
            ttft_ms: 0,
            ttft_n: 0,
        }
    }
}

impl Series {
    fn add(&mut self, c: &Call, now: u64) {
        let hour = u32::try_from(now / 3_600).unwrap_or(u32::MAX);
        let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
        for (ring, at) in [(&mut self.hours[..], hour), (&mut self.days[..], day)] {
            let b = &mut ring[at as usize % ring.len()];
            if b.at != at {
                *b = Bucket {
                    at,
                    ..Bucket::default()
                };
            }
            b.add(c);
        }
        self.total.add(c);
        self.cached = self.cached.saturating_add(c.cached);
        self.reasoning = self.reasoning.saturating_add(c.reasoning);
        self.estimated += u64::from(c.estimated);
        self.unpriced += u64::from(c.unpriced);
        self.latency_ms = self.latency_ms.saturating_add(c.latency_ms);
        if let Some(t) = c.ttft_ms {
            self.ttft_ms = self.ttft_ms.saturating_add(t);
            self.ttft_n += 1;
        }
    }

    fn sum(&self, w: Window, now: u64) -> Bucket {
        let (ring, unit, count): (&[Bucket], u64, u64) = match w {
            Window::Total => return self.total,
            Window::Day => (&self.hours, 3_600, 24),
            Window::Week => (&self.days, 86_400, 7),
            Window::Month => (&self.days, 86_400, 30),
        };
        let current = now / unit;
        let oldest = current.saturating_sub(count - 1);
        let mut out = Bucket::default();
        for b in ring {
            if b.requests > 0 && u64::from(b.at) >= oldest && u64::from(b.at) <= current {
                out.requests += b.requests;
                out.errors += b.errors;
                out.prompt = out.prompt.saturating_add(b.prompt);
                out.completion = out.completion.saturating_add(b.completion);
                out.cost_nanos = out.cost_nanos.saturating_add(b.cost_nanos);
            }
        }
        out
    }
}

/// The period a report covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// The last 24 hours (hourly buckets, the current one included).
    Day,
    /// The last 7 days (daily buckets, UTC).
    Week,
    /// The last 30 days.
    Month,
    /// Since the process started.
    Total,
}

impl Window {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "24h" => Self::Day,
            "7d" => Self::Week,
            "30d" => Self::Month,
            "total" => Self::Total,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::Total => "total",
        }
    }
}

/// What rows are grouped by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Model,
    Provider,
    UpstreamModel,
    Consumer,
    Key,
    Tenant,
}

impl GroupBy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "model" => Self::Model,
            "provider" => Self::Provider,
            "upstream_model" => Self::UpstreamModel,
            "consumer" => Self::Consumer,
            "key" => Self::Key,
            "tenant" => Self::Tenant,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Provider => "provider",
            Self::UpstreamModel => "upstream_model",
            Self::Consumer => "consumer",
            Self::Key => "key",
            Self::Tenant => "tenant",
        }
    }

    fn of(self, k: &SeriesKey) -> String {
        match self {
            Self::Model => k.model.to_string(),
            Self::Provider => k.provider.to_string(),
            Self::UpstreamModel => format!("{}/{}", k.provider, k.upstream),
            Self::Consumer => k.consumer.to_string(),
            Self::Key => k.key.to_string(),
            Self::Tenant => k.tenant.to_string(),
        }
    }
}

/// A report's parameters.
#[derive(Debug, Clone)]
pub struct Query {
    pub window: Window,
    pub group_by: GroupBy,
    pub tenant: Option<String>,
    pub consumer: Option<String>,
    pub limit: usize,
}

#[derive(Debug)]
struct Inner {
    max_series: usize,
    series: HashMap<SeriesKey, Series>,
    other: Series,
}

/// All series; outlives documents (sized by each).
#[derive(Debug)]
pub struct Usage {
    inner: Mutex<Inner>,
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                max_series: 1_000,
                series: HashMap::new(),
                other: Series::default(),
            }),
        }
    }
}

impl Usage {
    pub fn configure(&self, max_series: u32) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_series = max_series as usize;
    }

    pub fn record(&self, key: &SeriesKey, call: &Call, now: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner = &mut *g;
        if let Some(s) = inner.series.get_mut(key) {
            s.add(call, now);
        } else if inner.series.len() < inner.max_series {
            inner.series.entry(key.clone()).or_default().add(call, now);
        } else {
            inner.other.add(call, now);
        }
    }

    /// Series kept.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .series
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Rows for `q`, most expensive first (then most requests).
    pub fn query(&self, q: &Query, currency: &str, now: u64) -> Value {
        #[derive(Default)]
        struct Row {
            b: Bucket,
            cached: u64,
            reasoning: u64,
            estimated: u64,
            unpriced: u64,
            latency_ms: u64,
            ttft_ms: u64,
            ttft_n: u64,
        }
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let other_key = SeriesKey::other();
        let mut rows: HashMap<String, Row> = HashMap::new();
        let all = g
            .series
            .iter()
            .chain(std::iter::once((&other_key, &g.other)));
        for (k, s) in all {
            if q.tenant.as_deref().is_some_and(|t| *k.tenant != *t)
                || q.consumer.as_deref().is_some_and(|c| *k.consumer != *c)
            {
                continue;
            }
            let b = s.sum(q.window, now);
            if b.requests == 0 {
                continue;
            }
            let r = rows.entry(q.group_by.of(k)).or_default();
            r.b.requests += b.requests;
            r.b.errors += b.errors;
            r.b.prompt = r.b.prompt.saturating_add(b.prompt);
            r.b.completion = r.b.completion.saturating_add(b.completion);
            r.b.cost_nanos = r.b.cost_nanos.saturating_add(b.cost_nanos);
            // Breakdowns that are only kept as totals.
            if q.window == Window::Total {
                r.cached = r.cached.saturating_add(s.cached);
                r.reasoning = r.reasoning.saturating_add(s.reasoning);
                r.estimated += s.estimated;
                r.unpriced += s.unpriced;
                r.latency_ms = r.latency_ms.saturating_add(s.latency_ms);
                r.ttft_ms = r.ttft_ms.saturating_add(s.ttft_ms);
                r.ttft_n += s.ttft_n;
            }
        }
        let mut list: Vec<(String, Row)> = rows.into_iter().collect();
        list.sort_by(|a, b| {
            b.1.b
                .cost_nanos
                .cmp(&a.1.b.cost_nanos)
                .then(b.1.b.requests.cmp(&a.1.b.requests))
                .then(a.0.cmp(&b.0))
        });
        let total_rows = list.len();
        let mut total_cost = 0u64;
        let rows: Vec<Value> = list
            .into_iter()
            .take(q.limit)
            .map(|(name, r)| {
                total_cost = total_cost.saturating_add(r.b.cost_nanos);
                let mut row = json!({
                    q.group_by.name(): name,
                    "requests": r.b.requests,
                    "errors": r.b.errors,
                    "prompt_tokens": r.b.prompt,
                    "completion_tokens": r.b.completion,
                    "estimated_cost": ployrix_gateway_config::ai_gateway::format_nanos(r.b.cost_nanos),
                });
                if q.window == Window::Total {
                    row["cached_tokens"] = json!(r.cached);
                    row["reasoning_tokens"] = json!(r.reasoning);
                    row["estimated_token_requests"] = json!(r.estimated);
                    row["unpriced_requests"] = json!(r.unpriced);
                    row["avg_latency_ms"] = json!(r.latency_ms.checked_div(r.b.requests));
                    row["avg_ttft_ms"] = json!(r.ttft_ms.checked_div(r.ttft_n));
                }
                row
            })
            .collect();
        json!({
            "window": q.window.name(),
            "group_by": q.group_by.name(),
            "currency": currency,
            "cost_note": "estimates from the configured price tables, not invoices",
            "rows": rows,
            "total_rows": total_rows,
            "shown_estimated_cost": ployrix_gateway_config::ai_gateway::format_nanos(total_cost),
            "series": g.series.len(),
            "max_series": g.max_series,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(model: &str, consumer: &str) -> SeriesKey {
        SeriesKey {
            tenant: "t".into(),
            consumer: consumer.into(),
            key: "-".into(),
            model: model.into(),
            provider: "p".into(),
            upstream: "u".into(),
        }
    }

    #[test]
    fn rows_group_window_and_stay_bounded() {
        let u = Usage::default();
        u.configure(2);
        let call = |cost| Call {
            prompt: 10,
            completion: 5,
            cost_nanos: cost,
            latency_ms: 100,
            ..Call::default()
        };
        let now = 100 * 86_400;
        u.record(&key("a", "x"), &call(3_000_000_000), now);
        u.record(&key("a", "y"), &call(1), now - 2 * 86_400);
        u.record(&key("b", "x"), &call(1), now); // third series → _other
        assert_eq!(u.len(), 2);
        let q = |w, g| Query {
            window: w,
            group_by: g,
            tenant: None,
            consumer: None,
            limit: 10,
        };
        let r = u.query(&q(Window::Day, GroupBy::Model), "USD", now);
        assert_eq!(r["rows"][0]["model"], "a");
        assert_eq!(r["rows"][0]["requests"], 1, "the older call is outside 24h");
        assert_eq!(r["rows"][0]["estimated_cost"], "3.00");
        assert_eq!(r["rows"][1]["model"], "_other");
        let r = u.query(&q(Window::Week, GroupBy::Consumer), "USD", now);
        assert_eq!(r["rows"][0]["consumer"], "x");
        assert_eq!(r["total_rows"], 3);
        let r = u.query(&q(Window::Total, GroupBy::Model), "USD", now);
        assert_eq!(r["rows"][0]["requests"], 2);
        assert_eq!(r["rows"][0]["avg_latency_ms"], 100);
        assert_eq!(
            r["cost_note"],
            "estimates from the configured price tables, not invoices"
        );
    }
}
