//! Per-route traffic, read from the gateway's own Prometheus counters
//! (`gateway_requests_total` by status class and
//! `gateway_request_duration_seconds`), summed over listeners. The counters
//! are cumulative since the gateway started; clients poll and take the
//! difference between two answers for rates, or open the live stream
//! ([`live`]), where the panel takes the differences once for all viewers.
//! Nothing is invented: a route the gateway has not counted is absent.

pub mod live;

use serde::Serialize;
use std::collections::BTreeMap;

/// Most routes reported (the gateway's own limit is far lower).
const MAX_ROUTES: usize = 10_000;
/// Longest metrics line considered; longer ones are skipped.
const MAX_LINE: usize = 4096;

/// The gateway's `route` label for requests that matched no route.
pub const UNMATCHED_LABEL: &str = "none";

/// How requests that matched no route are named for people: not a route
/// id (ids have no brackets or spaces), so it reads as what it is and
/// cannot be taken for a route called `none`.
pub const NO_ROUTE: &str = "(no route)";

/// The name to show for one entry of a traffic answer (`route`, with
/// `unmatched` set for the requests no route matched).
pub fn shown_route(entry: &serde_json::Value) -> &str {
    if entry["unmatched"] == true {
        NO_ROUTE
    } else {
        entry["route"].as_str().unwrap_or("")
    }
}

/// One route's counters since the gateway started.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RouteTraffic {
    /// The route id, or `none` (the gateway's metric label) for requests
    /// no route matched; `unmatched` tells the two apart.
    pub route: String,
    /// These are the requests no route matched. Clients show them as
    /// [`NO_ROUTE`], which no route id can be, instead of the label.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unmatched: bool,
    /// Answers by class: `1xx` … `5xx`.
    pub requests: BTreeMap<String, u64>,
    pub total: u64,
    /// Sum and count of request durations (seconds).
    pub seconds_sum: f64,
    pub seconds_count: u64,
    /// Estimated from the histogram buckets; absent without samples.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    #[serde(skip)]
    buckets: BTreeMap<OrdF64, u64>,
}

/// A bucket bound that sorts (`+Inf` last).
#[derive(Debug, Clone, Copy)]
struct OrdF64(f64);
impl PartialEq for OrdF64 {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o).is_eq()
    }
}
impl Eq for OrdF64 {}
impl PartialOrd for OrdF64 {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for OrdF64 {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&o.0)
    }
}

/// Label pairs of one sample, in order.
type Labels = Vec<(String, String)>;

/// Labels of one sample line: `name{a="x",b="y"} value`. Escapes `\"`,
/// `\\` and `\n` as in the exposition format. `None` for a malformed line.
fn sample(line: &str) -> Option<(&str, Labels, f64)> {
    let (head, value) = line.rsplit_once(' ')?;
    let value: f64 = value.trim().parse().ok()?;
    let Some((name, rest)) = head.split_once('{') else {
        return Some((head.trim(), Vec::new(), value));
    };
    let body = rest.strip_suffix('}')?;
    let mut labels = Vec::new();
    let mut chars = body.chars().peekable();
    loop {
        let key: String = chars.by_ref().take_while(|c| *c != '=').collect();
        if key.is_empty() {
            break;
        }
        if chars.next() != Some('"') {
            return None;
        }
        let mut v = String::new();
        loop {
            match chars.next()? {
                '\\' => match chars.next()? {
                    'n' => v.push('\n'),
                    c => v.push(c),
                },
                '"' => break,
                c => v.push(c),
            }
        }
        labels.push((key.trim().to_owned(), v));
        match chars.next() {
            Some(',') => {}
            None => break,
            Some(_) => return None,
        }
    }
    Some((name.trim(), labels, value))
}

fn label<'a>(labels: &'a [(String, String)], k: &str) -> Option<&'a str> {
    labels
        .iter()
        .find(|(key, _)| key == k)
        .map(|(_, v)| v.as_str())
}

/// A quantile from cumulative buckets, interpolated inside the bucket it
/// falls in (as Prometheus' `histogram_quantile`), in milliseconds.
fn quantile(buckets: &BTreeMap<OrdF64, u64>, q: f64) -> Option<f64> {
    let total = *buckets.values().last()?;
    if total == 0 {
        return None;
    }
    let rank = q * total as f64;
    let (mut lo, mut below) = (0.0_f64, 0_u64);
    for (le, &n) in buckets {
        if n as f64 >= rank {
            if le.0.is_infinite() {
                // Beyond the last finite bound: report that bound.
                return Some(lo * 1000.0);
            }
            let inside = (n - below) as f64;
            let frac = if inside > 0.0 {
                (rank - below as f64) / inside
            } else {
                0.0
            };
            return Some((lo + (le.0 - lo) * frac) * 1000.0);
        }
        lo = le.0;
        below = n;
    }
    None
}

/// Per-route counters from the gateway's metrics text, sorted by route.
pub fn parse(text: &str) -> Vec<RouteTraffic> {
    let mut by: BTreeMap<String, RouteTraffic> = BTreeMap::new();
    for line in text.lines() {
        if line.len() > MAX_LINE || line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let Some((name, labels, value)) = sample(line) else {
            continue;
        };
        let family = match name {
            "gateway_requests_total"
            | "gateway_request_duration_seconds_sum"
            | "gateway_request_duration_seconds_count"
            | "gateway_request_duration_seconds_bucket" => name,
            _ => continue,
        };
        let Some(route) = label(&labels, "route") else {
            continue;
        };
        if !value.is_finite() || value < 0.0 {
            continue;
        }
        if !by.contains_key(route) && by.len() >= MAX_ROUTES {
            continue;
        }
        let r = by.entry(route.to_owned()).or_insert_with(|| RouteTraffic {
            route: route.to_owned(),
            unmatched: route == UNMATCHED_LABEL,
            ..RouteTraffic::default()
        });
        // Counters are whole numbers; f64 holds them exactly to 2^53.
        let n = value as u64;
        match family {
            "gateway_requests_total" => {
                if let Some(code) = label(&labels, "code")
                    .filter(|c| matches!(*c, "1xx" | "2xx" | "3xx" | "4xx" | "5xx"))
                {
                    let c = r.requests.entry(code.to_owned()).or_default();
                    *c = c.saturating_add(n);
                    r.total = r.total.saturating_add(n);
                }
            }
            "gateway_request_duration_seconds_sum" => r.seconds_sum += value,
            "gateway_request_duration_seconds_count" => {
                r.seconds_count = r.seconds_count.saturating_add(n);
            }
            _ => {
                let le = match label(&labels, "le") {
                    Some("+Inf") => f64::INFINITY,
                    Some(x) => match x.parse::<f64>() {
                        Ok(v) if v.is_finite() && v >= 0.0 => v,
                        _ => continue,
                    },
                    None => continue,
                };
                let b = r.buckets.entry(OrdF64(le)).or_default();
                *b = b.saturating_add(n);
            }
        }
    }
    by.into_values()
        .map(|mut r| {
            r.p50_ms = quantile(&r.buckets, 0.5);
            r.p95_ms = quantile(&r.buckets, 0.95);
            r
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = r#"# HELP gateway_requests_total Requests.
# TYPE gateway_requests_total counter
gateway_requests_total{listener="web",route="shop",code="2xx"} 90
gateway_requests_total{listener="tls",route="shop",code="2xx"} 10
gateway_requests_total{listener="web",route="shop",code="5xx"} 5
gateway_requests_total{listener="web",route="none",code="4xx"} 3
gateway_requests_total{listener="web",route="odd\"id",code="2xx"} 1
gateway_requests_total{listener="web",route="shop",code="9xx"} 7
gateway_request_duration_seconds_sum{listener="web",route="shop"} 2.5
gateway_request_duration_seconds_count{listener="web",route="shop"} 100
gateway_request_duration_seconds_bucket{le="0.01",listener="web",route="shop"} 40
gateway_request_duration_seconds_bucket{le="0.1",listener="web",route="shop"} 90
gateway_request_duration_seconds_bucket{le="1",listener="web",route="shop"} 100
gateway_request_duration_seconds_bucket{le="+Inf",listener="web",route="shop"} 100
other_metric{route="shop"} 99
gateway_requests_total{listener="web",route="shop",code="2xx"} NaN
broken{route="x" 1
"#;

    #[test]
    fn counters_are_summed_per_route_across_listeners() {
        let r = parse(TEXT);
        let names: Vec<&str> = r.iter().map(|x| x.route.as_str()).collect();
        assert_eq!(names, ["none", "odd\"id", "shop"]);
        let shop = &r[2];
        assert_eq!(shop.requests["2xx"], 100);
        assert_eq!(shop.requests["5xx"], 5);
        assert_eq!(shop.total, 105, "unknown classes are not counted");
        assert_eq!(shop.seconds_count, 100);
        assert!((shop.seconds_sum - 2.5).abs() < 1e-9);
    }

    #[test]
    fn requests_no_route_matched_are_named_unlike_any_route() {
        let r = parse(TEXT);
        assert!(r[0].unmatched && !r[2].unmatched);
        let json = serde_json::to_value(&r).expect("json");
        assert_eq!(json[0]["unmatched"], true);
        assert!(json[2].get("unmatched").is_none());
        assert_eq!(shown_route(&json[0]), NO_ROUTE);
        assert_eq!(shown_route(&json[2]), "shop");
        // Route ids have no brackets or spaces.
        assert!(NO_ROUTE.contains(['(', ' ']));
    }

    #[test]
    fn quantiles_are_interpolated_inside_their_bucket() {
        let shop = &parse(TEXT)[2];
        // Rank 50 of 100: between 40 (≤10 ms) and 90 (≤100 ms).
        let p50 = shop.p50_ms.expect("p50");
        assert!((p50 - 28.0).abs() < 1e-6, "{p50}");
        // Rank 95: between 90 (≤100 ms) and 100 (≤1 s).
        let p95 = shop.p95_ms.expect("p95");
        assert!((p95 - 550.0).abs() < 1e-6, "{p95}");
        assert_eq!(parse(TEXT)[0].p50_ms, None, "no samples, no estimate");
    }

    #[test]
    fn arbitrary_text_never_panics_and_routes_are_bounded() {
        for t in [
            "",
            "{",
            "a{b=\"",
            "a{b=\"\\",
            "a{=\"x\"} 1",
            "a{b=\"c\"x} 1",
            "x 1e400",
        ] {
            let _ = parse(t);
        }
        let many: String = (0..(MAX_ROUTES + 50))
            .map(|i| format!("gateway_requests_total{{route=\"r{i}\",code=\"2xx\"}} 1\n"))
            .collect();
        assert_eq!(parse(&many).len(), MAX_ROUTES);
    }
}
