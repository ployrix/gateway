//! What a panel and its gateways tell each other so that rate limits and
//! quotas count over all of them (ADR G0020), and the calendar windows of
//! quotas, which both sides must cut alike.
//!
//! The panel asks each gateway in turn (`POST /shared-usage` on its admin
//! API, about once a second): it brings what the other gateways counted
//! and takes back what this one counted. Quota numbers are totals of a
//! window, so an exchange that is lost or repeated does no harm; rate
//! limit numbers are what was let through since the last exchange.

use serde::{Deserialize, Serialize};

/// The admin API path.
pub const PATH: &str = "/shared-usage";
/// Most quota entries, and most rate limit entries, in one message.
pub const MAX_ENTRIES: usize = 10_000;
/// Largest message.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
/// Longest subject or key taken.
pub const MAX_NAME: usize = 512;

/// The rate limiter name of consumers' own limits (keys: consumer ids).
/// Routes' limiters are named `<tenant>\0<route>`, which this cannot be.
pub const CONSUMERS: &str = "consumers";

/// A quota subject on one gateway: (subject, when, counted here since the
/// gateway started, counted anywhere as far as it knows), the counts per
/// window of [`WINDOWS`] that holds `when`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedHere(pub String, pub u64, pub [u64; 4], pub [u64; 4]);

/// A quota subject for one gateway: (subject, when, counted elsewhere).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedElsewhere(pub String, pub u64, pub [u64; 4]);

/// Requests a rate limiter let through: (limiter, key, how many).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LetThrough(pub String, pub String, pub u32);

/// The panel's message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    /// The panel process: another one knows nothing yet and must be told
    /// everything again.
    pub panel: String,
    /// The time `rates` were let through in (milliseconds).
    pub over_ms: u32,
    #[serde(default)]
    pub quotas: Vec<CountedElsewhere>,
    #[serde(default)]
    pub rates: Vec<LetThrough>,
}

/// The gateway's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// The gateway process: another one counts from zero.
    pub run: String,
    #[serde(default)]
    pub quotas: Vec<CountedHere>,
    #[serde(default)]
    pub rates: Vec<LetThrough>,
    /// Not everything fitted: ask again.
    #[serde(default)]
    pub more: bool,
}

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
/// end) in Unix seconds, UTC. Times after the year 9999 count as its end
/// (a message may bring any number).
pub fn window(w: usize, now: u64) -> (u64, u64) {
    let now = now.min(253_402_300_799);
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

/// The starts of the four windows that contain `now`.
pub fn starts(now: u64) -> [u64; 4] {
    std::array::from_fn(|w| window(w, now).0)
}

impl crate::GatewayConfig {
    /// Whether the document has a rate limit or a quota: something several
    /// gateways that run it should count together.
    pub fn counts_requests(&self) -> bool {
        self.routes.iter().any(|r| {
            r.middlewares.rate_limit.is_some()
                || r.middlewares.quota.as_ref().is_some_and(|q| !q.is_empty())
        }) || self.api_gateway.as_ref().is_some_and(|a| {
            a.consumers.iter().any(|c| {
                c.rate_limit.is_some()
                    || c.quota.is_some()
                    || c.api_keys.iter().any(|k| k.quota.is_some())
            })
        })
    }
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
        // Times a message may bring are no panic.
        for t in [0, 1, u64::MAX, u64::MAX / 86_400, i64::MAX as u64] {
            let _ = starts(t);
        }
    }

    #[test]
    fn messages_are_short_and_read_back() {
        let a = Answer {
            run: "r".into(),
            quotas: vec![CountedHere("c:acme".into(), 7, [1, 2, 3, 4], [5, 6, 7, 8])],
            rates: vec![LetThrough("t\0r".into(), "192.0.2.1".into(), 3)],
            more: false,
        };
        let text = serde_json::to_string(&a).expect("json");
        assert!(
            text.contains(r#"["c:acme",7,[1,2,3,4],[5,6,7,8]]"#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Answer>(&text).expect("back"), a);
        let ask: Ask = serde_json::from_str(r#"{"panel":"p","over_ms":1000}"#).expect("ask");
        assert!(ask.quotas.is_empty() && ask.rates.is_empty());
    }
}
