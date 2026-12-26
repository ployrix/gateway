//! Spend and token budgets with reservations, and the price tables that
//! turn tokens into (estimated) money.
//!
//! A call first reserves the most it can cost against every budget that
//! applies, under one lock and all or nothing; afterwards the reservation
//! is replaced by what it really cost. Spent + reserved never passes a
//! limit, so parallel calls cannot overspend together. Amounts are
//! integer nano-units of the document's currency, rounded up.

use crate::api_gateway::quota::window;
use ployrix_gateway_config::ai_gateway::{AiBudget, BudgetScope, ModelPricing};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The state file in `--state-dir`.
pub const STATE_FILE: &str = "ai-budgets.json";
/// Largest state file read.
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
/// Entries read from the state file at most.
const MAX_SAVED: usize = 4 * ployrix_gateway_config::ai_gateway::MAX_BUDGETS;

/// Prices of one version, in micro-units per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub input: u64,
    pub output: u64,
    pub cached_input: u64,
    /// The version's `since`, to name it in analytics.
    pub since: u64,
}

impl Price {
    /// What `tokens` cost at `micros_per_mtok`, in nano-units, rounded up.
    fn nanos(tokens: u64, micros_per_mtok: u64) -> u64 {
        // micro per 10^6 tokens = pico per token; nano = pico / 1000.
        let pico = u128::from(tokens) * u128::from(micros_per_mtok);
        u64::try_from(pico.div_ceil(1_000)).unwrap_or(u64::MAX)
    }

    /// The cost of a call (nano-units).
    pub fn cost(&self, prompt: u64, cached: u64, completion: u64) -> u64 {
        let cached = cached.min(prompt);
        Self::nanos(prompt - cached, self.input)
            .saturating_add(Self::nanos(cached, self.cached_input))
            .saturating_add(Self::nanos(completion, self.output))
    }
}

/// Price tables by (provider, upstream model), versions sorted by `since`.
#[derive(Debug, Default)]
pub struct Pricing(HashMap<(Box<str>, Box<str>), Vec<Price>>);

impl Pricing {
    pub fn new(list: &[ModelPricing]) -> Self {
        let mut map = HashMap::new();
        for p in list {
            let mut v: Vec<Price> = p
                .versions
                .iter()
                .map(|v| Price {
                    input: v.input.micros(),
                    output: v.output.micros(),
                    cached_input: v.cached_input.unwrap_or(v.input).micros(),
                    since: v.since,
                })
                .collect();
            v.sort_by_key(|p| p.since);
            map.insert((p.provider.as_str().into(), p.model.as_str().into()), v);
        }
        Self(map)
    }

    /// The version in force at `now` (Unix seconds).
    pub fn at(&self, provider: &str, model: &str, now: u64) -> Option<Price> {
        self.0
            .get(&(provider.into(), model.into()))?
            .iter()
            .rev()
            .find(|p| p.since <= now)
            .copied()
    }
}

/// Limits of one budget, in nano-units and tokens.
#[derive(Debug, Clone)]
pub struct Budget {
    pub id: Arc<str>,
    pub scope: BudgetScope,
    pub subject: Arc<str>,
    /// Counter key: `c:`, `k:` or `t:` and the subject.
    key: Arc<str>,
    /// [day, month] spend limits (nano-units).
    spend: [Option<u64>; 2],
    /// [day, month] token limits.
    tokens: [Option<u64>; 2],
}

impl Budget {
    pub fn has_spend(&self) -> bool {
        self.spend.iter().any(Option::is_some)
    }
}

/// The budgets of one document, by what they limit.
#[derive(Debug, Default)]
pub struct Budgets {
    by_key: HashMap<Arc<str>, Arc<Budget>>,
}

pub fn counter_key(scope: BudgetScope, subject: &str) -> String {
    let p = match scope {
        BudgetScope::Consumer => "c",
        BudgetScope::Key => "k",
        BudgetScope::Tenant => "t",
    };
    format!("{p}:{subject}")
}

impl Budgets {
    pub fn new(list: &[AiBudget]) -> Self {
        let nanos = |m: Option<ployrix_gateway_config::ai_gateway::Money>| {
            m.map(|m| m.micros().saturating_mul(1_000))
        };
        let by_key = list
            .iter()
            .map(|b| {
                let key: Arc<str> = counter_key(b.scope, &b.subject).into();
                (
                    key.clone(),
                    Arc::new(Budget {
                        id: b.id.as_str().into(),
                        scope: b.scope,
                        subject: b.subject.as_str().into(),
                        key,
                        spend: [nanos(b.daily_spend), nanos(b.monthly_spend)],
                        tokens: [b.daily_tokens, b.monthly_tokens],
                    }),
                )
            })
            .collect();
        Self { by_key }
    }

    /// The budgets that apply to a call: its consumer's, its key's and its
    /// tenant's.
    pub fn applicable(
        &self,
        consumer: Option<&str>,
        key: Option<&str>,
        tenant: &str,
    ) -> Vec<Arc<Budget>> {
        [
            consumer.map(|c| counter_key(BudgetScope::Consumer, c)),
            key.map(|k| counter_key(BudgetScope::Key, k)),
            Some(counter_key(BudgetScope::Tenant, tenant)),
        ]
        .into_iter()
        .flatten()
        .filter_map(|k| self.by_key.get(k.as_str()).cloned())
        .collect()
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<Budget>> {
        self.by_key.values()
    }
}

/// One budget's counts.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
struct Counter {
    /// Start of the day and month windows these counts are for.
    day: u64,
    month: u64,
    /// [day, month] spent (nano-units) and tokens.
    spent: [u64; 2],
    tokens: [u64; 2],
    /// In flight, not yet settled (never saved).
    #[serde(skip)]
    reserved_spend: u64,
    #[serde(skip)]
    reserved_tokens: u64,
}

impl Counter {
    fn roll(&mut self, now: u64) {
        let (day, month) = (window(2, now).0, window(3, now).0);
        if self.day != day {
            self.day = day;
            self.spent[0] = 0;
            self.tokens[0] = 0;
        }
        if self.month != month {
            self.month = month;
            self.spent[1] = 0;
            self.tokens[1] = 0;
        }
    }
}

/// Why a call does not fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exhausted {
    pub budget: Arc<str>,
    /// `daily` or `monthly`.
    pub window: &'static str,
    /// `spend` or `tokens`.
    pub kind: &'static str,
    /// Seconds until the window starts again.
    pub resets_in: u64,
}

/// What one budget has used, for the admin API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Used {
    pub spent: [u64; 2],
    pub tokens: [u64; 2],
    pub reserved_spend: u64,
    pub reserved_tokens: u64,
}

/// Counters of every budget; outlives documents, so reapplying one keeps
/// what was spent.
#[derive(Debug, Default)]
pub struct BudgetStore {
    counters: Mutex<HashMap<Arc<str>, Counter>>,
    dirty: AtomicBool,
    /// Held while they are written.
    saving: Mutex<()>,
}

/// Held while a call is in flight: settled once with the real cost, or
/// given back unused when dropped unsettled.
#[derive(Debug)]
pub struct Reservation {
    store: Arc<BudgetStore>,
    keys: Vec<Arc<str>>,
    spend: u64,
    tokens: u64,
    settled: bool,
}

impl BudgetStore {
    /// Reserves `spend` nano-units and `tokens` tokens on every budget of
    /// `budgets`, or none when one of them has no room.
    pub fn reserve(
        self: &Arc<Self>,
        budgets: &[Arc<Budget>],
        spend: u64,
        tokens: u64,
        now: u64,
    ) -> Result<Reservation, Exhausted> {
        let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        for b in budgets {
            let c = map.entry(b.key.clone()).or_default();
            c.roll(now);
            for (w, name) in [(0, "daily"), (1, "monthly")] {
                let resets_in = window(2 + w, now).1.saturating_sub(now);
                // Spent to the limit (or past it: a call may cost more
                // than was left) closes the budget, even for free calls.
                if let Some(limit) = b.spend[w]
                    && (c.spent[w] >= limit
                        || c.spent[w]
                            .saturating_add(c.reserved_spend)
                            .saturating_add(spend)
                            > limit)
                {
                    return Err(Exhausted {
                        budget: b.id.clone(),
                        window: name,
                        kind: "spend",
                        resets_in,
                    });
                }
                if let Some(limit) = b.tokens[w]
                    && (c.tokens[w] >= limit
                        || c.tokens[w]
                            .saturating_add(c.reserved_tokens)
                            .saturating_add(tokens)
                            > limit)
                {
                    return Err(Exhausted {
                        budget: b.id.clone(),
                        window: name,
                        kind: "tokens",
                        resets_in,
                    });
                }
            }
        }
        for b in budgets {
            if let Some(c) = map.get_mut(&b.key) {
                c.reserved_spend = c.reserved_spend.saturating_add(spend);
                c.reserved_tokens = c.reserved_tokens.saturating_add(tokens);
            }
        }
        Ok(Reservation {
            store: self.clone(),
            keys: budgets.iter().map(|b| b.key.clone()).collect(),
            spend,
            tokens,
            settled: false,
        })
    }

    fn release(&self, r: &Reservation, actual: Option<(u64, u64)>, now: u64) {
        if r.keys.is_empty() {
            return;
        }
        let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        for k in &r.keys {
            let Some(c) = map.get_mut(k) else { continue };
            c.reserved_spend = c.reserved_spend.saturating_sub(r.spend);
            c.reserved_tokens = c.reserved_tokens.saturating_sub(r.tokens);
            if let Some((spend, tokens)) = actual {
                c.roll(now);
                for w in 0..2 {
                    c.spent[w] = c.spent[w].saturating_add(spend);
                    c.tokens[w] = c.tokens[w].saturating_add(tokens);
                }
            }
        }
        if actual.is_some() {
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// What a budget has used now.
    pub fn used(&self, b: &Budget, now: u64) -> Used {
        let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = map.get_mut(&b.key) else {
            return Used::default();
        };
        c.roll(now);
        Used {
            spent: c.spent,
            tokens: c.tokens,
            reserved_spend: c.reserved_spend,
            reserved_tokens: c.reserved_tokens,
        }
    }

    /// Reads saved day and month counts (a missing or unreadable file
    /// starts from zero, logged).
    pub fn load(&self, dir: &Path, now: u64) {
        #[derive(serde::Deserialize)]
        struct File {
            version: u32,
            counters: Vec<(String, Counter)>,
        }
        let path = dir.join(STATE_FILE);
        let read = || -> Result<Option<File>, String> {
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
                tracing::warn!(path = %path.display(), "AI budget state of another version ignored");
                return;
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "AI budget state not read; counting from zero");
                return;
            }
        };
        let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        for (k, mut saved) in file.counters.into_iter().take(MAX_SAVED) {
            if k.is_empty() || k.len() > 300 {
                continue;
            }
            saved.roll(now);
            let c = map.entry(k.as_str().into()).or_default();
            c.roll(now);
            for w in 0..2 {
                c.spent[w] = c.spent[w].max(saved.spent[w]);
                c.tokens[w] = c.tokens[w].max(saved.tokens[w]);
            }
        }
    }

    /// Writes the current day's and month's counts when something changed
    /// (temporary file, fsync, rename, directory fsync, mode 0600). One at
    /// a time, so that older numbers never come after newer ones.
    pub fn save(&self, dir: &Path, now: u64) -> std::io::Result<bool> {
        #[derive(serde::Serialize)]
        struct File<'a> {
            version: u32,
            counters: Vec<(&'a str, Counter)>,
        }
        let _turn = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return Ok(false);
        }
        let body = {
            let mut map = self.counters.lock().unwrap_or_else(|e| e.into_inner());
            let counters: Vec<(&str, Counter)> = map
                .iter_mut()
                .filter_map(|(k, c)| {
                    c.roll(now);
                    (c.spent[1] > 0 || c.tokens[1] > 0).then_some((&**k, *c))
                })
                .collect();
            serde_json::to_vec(&File {
                version: 1,
                counters,
            })
            .map_err(std::io::Error::other)?
        };
        let result = crate::api_gateway::quota::write_atomically(dir, STATE_FILE, &body);
        if result.is_err() {
            self.dirty.store(true, Ordering::Relaxed);
        }
        result.map(|()| true)
    }

    /// Counters kept (tests and the footprint).
    pub fn len(&self) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Reservation {
    /// Replaces the reservation by what the call cost.
    pub fn settle(mut self, spend: u64, tokens: u64, now: u64) {
        self.settled = true;
        self.store.release(&self, Some((spend, tokens)), now);
    }

    /// What was reserved (nano-units, tokens).
    pub fn amounts(&self) -> (u64, u64) {
        (self.spend, self.tokens)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.settled {
            self.store
                .release(self, None, crate::api_gateway::now_unix());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::ai_gateway::Money;

    fn budget(daily: &str, daily_tokens: Option<u64>) -> Budgets {
        Budgets::new(&[AiBudget {
            id: "b".into(),
            scope: BudgetScope::Consumer,
            subject: "acme".into(),
            daily_spend: Some(Money::parse(daily).expect("money")),
            monthly_spend: None,
            daily_tokens,
            monthly_tokens: None,
        }])
    }

    #[test]
    fn prices_round_up_in_nano_units() {
        let p = Price {
            input: 2_500_000,
            output: 10_000_000,
            cached_input: 1_250_000,
            since: 0,
        };
        // 1000 input at $2.50/M = $0.0025; 100 output at $10/M = $0.001.
        assert_eq!(p.cost(1_000, 0, 100), 2_500_000 + 1_000_000);
        assert_eq!(p.cost(1_000, 400, 0), 1_500_000 + 500_000);
        assert_eq!(Price::nanos(1, 1), 1, "rounded up");
        let table = Pricing::new(&[ModelPricing {
            provider: "p".into(),
            model: "m".into(),
            versions: vec![
                ployrix_gateway_config::ai_gateway::PriceVersion {
                    since: 100,
                    input: Money::parse("2").expect("m"),
                    output: Money::parse("4").expect("m"),
                    cached_input: None,
                    note: None,
                },
                ployrix_gateway_config::ai_gateway::PriceVersion {
                    since: 0,
                    input: Money::parse("1").expect("m"),
                    output: Money::parse("2").expect("m"),
                    cached_input: None,
                    note: None,
                },
            ],
        }]);
        assert_eq!(table.at("p", "m", 50).map(|p| p.input), Some(1_000_000));
        assert_eq!(table.at("p", "m", 100).map(|p| p.input), Some(2_000_000));
        assert_eq!(
            table.at("p", "m", 100).map(|p| p.cached_input),
            Some(2_000_000)
        );
        assert!(table.at("p", "other", 100).is_none());
    }

    #[test]
    fn reservations_never_exceed_a_limit() {
        let store = Arc::new(BudgetStore::default());
        let budgets = budget("1", Some(1_000));
        let b = budgets.applicable(Some("acme"), None, "t");
        assert_eq!(b.len(), 1);
        let unit = NANOS_PER_UNIT / 4;
        let r1 = store.reserve(&b, unit, 100, 0).expect("fits");
        let r2 = store.reserve(&b, unit, 100, 0).expect("fits");
        let r3 = store.reserve(&b, unit, 100, 0).expect("fits");
        let r4 = store.reserve(&b, unit, 100, 0).expect("fits exactly");
        let e = store.reserve(&b, 1, 1, 0).expect_err("full");
        assert_eq!((e.kind, e.window), ("spend", "daily"));
        // Settling below the reservation frees room; dropping frees all.
        r1.settle(unit / 2, 10, 0);
        drop(r2);
        let used = store.used(&b[0], 0);
        assert_eq!(used.spent[0], unit / 2);
        assert_eq!(used.reserved_spend, 2 * unit);
        assert!(store.reserve(&b, unit, 100, 0).is_ok());
        // Tokens are limited too.
        let e = store.reserve(&b, 0, 1_000, 0).expect_err("tokens");
        assert_eq!(e.kind, "tokens");
        drop((r3, r4));
        // A new day starts from zero.
        assert!(store.reserve(&b, NANOS_PER_UNIT, 1_000, 86_400).is_ok());
    }

    #[test]
    fn a_spent_budget_is_closed() {
        // A call that cost more than was left is recorded in full, and
        // nothing more fits, not even a free call.
        let store = Arc::new(BudgetStore::default());
        let budgets = budget("1", Some(100));
        let b = budgets.applicable(Some("acme"), None, "t");
        store
            .reserve(&b, NANOS_PER_UNIT / 2, 10, 0)
            .expect("fits")
            .settle(3 * NANOS_PER_UNIT, 10, 0);
        assert_eq!(store.used(&b[0], 0).spent[0], 3 * NANOS_PER_UNIT);
        assert!(store.reserve(&b, 0, 0, 0).is_err());
        // Spent exactly to the limit: closed too.
        let store = Arc::new(BudgetStore::default());
        store
            .reserve(&b, NANOS_PER_UNIT / 2, 10, 0)
            .expect("fits")
            .settle(NANOS_PER_UNIT, 10, 0);
        let e = store.reserve(&b, 0, 0, 0).expect_err("closed");
        assert_eq!(e.kind, "spend");
        // The token limit alike.
        let store = Arc::new(BudgetStore::default());
        store.reserve(&b, 0, 10, 0).expect("fits").settle(0, 100, 0);
        let e = store.reserve(&b, 0, 0, 0).expect_err("closed");
        assert_eq!(e.kind, "tokens");
    }

    #[test]
    fn parallel_reservations_cannot_overspend() {
        let store = Arc::new(BudgetStore::default());
        let budgets = Arc::new(budget("10", None));
        let each = NANOS_PER_UNIT; // ten fit
        let ok = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..64 {
                s.spawn(|| {
                    let b = budgets.applicable(Some("acme"), None, "t");
                    if let Ok(r) = store.reserve(&b, each, 1, 0) {
                        ok.fetch_add(1, Ordering::SeqCst);
                        r.settle(each, 1, 0);
                    }
                });
            }
        });
        assert_eq!(ok.load(Ordering::SeqCst), 10);
        let b = budgets.applicable(Some("acme"), None, "t");
        assert_eq!(store.used(&b[0], 0).spent[0], 10 * each);
    }

    #[test]
    fn counts_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "pgw-ai-budget-{}-{}",
            std::process::id(),
            crate::api_gateway::now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let now = 40 * 86_400 + 5;
        let store = Arc::new(BudgetStore::default());
        let budgets = budget("10", None);
        let b = budgets.applicable(Some("acme"), None, "t");
        store
            .reserve(&b, 5, 1, now)
            .expect("fits")
            .settle(7, 3, now);
        assert!(store.save(&dir, now).expect("saved"));
        assert!(!store.save(&dir, now).expect("unchanged"));
        store.dirty.store(true, Ordering::Relaxed);
        let held = store.saving.lock().expect("lock");
        std::thread::scope(|s| {
            let next = s.spawn(|| store.save(&dir, now));
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!next.is_finished(), "beside one that a disk holds up");
            drop(held);
            assert!(next.join().expect("thread").expect("saved"));
        });
        let again = BudgetStore::default();
        again.load(&dir, now + 10);
        let u = again.used(&b[0], now + 10);
        assert_eq!((u.spent, u.tokens), ([7, 7], [3, 3]));
        // The next day keeps the month only.
        let u = again.used(&b[0], now + 86_400);
        assert_eq!((u.spent, u.tokens), ([0, 7], [0, 3]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(STATE_FILE))
                .expect("file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    const NANOS_PER_UNIT: u64 = ployrix_gateway_config::ai_gateway::NANOS;
}
