//! Rate limits and quotas counted over every gateway of this panel (ADR
//! G0020).
//!
//! Each gateway decides on its own and never waits for another; about once
//! a second the panel asks each what it counted and tells it what the
//! others did. Nobody has to switch it on: it runs while there is a node
//! and the running version has a rate limit or a quota. A gateway that
//! cannot be reached, or runs a version without the exchange, counts alone
//! (as every gateway does while the panel is away), and its state says so.
//!
//! The [`Ledger`] lives in memory only. For quotas it keeps, per subject
//! and calendar window, what each gateway process counted, and what is
//! known to have been counted by processes that are gone. A new panel
//! process learns both from the gateways: each reports its own counts and
//! the sum it knows. For rate limits it only passes on what was let
//! through in the last second.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ployrix_gateway_config::GatewayConfig;
use ployrix_gateway_config::shared_usage::{
    Answer, Ask, CountedElsewhere, CountedHere, LetThrough, MAX_BYTES, MAX_ENTRIES, MAX_NAME, PATH,
    starts,
};
use serde::Serialize;

use crate::gateway::{GatewayApi, Line};
use crate::nodes::Node;
use crate::web::State;

/// How often each gateway is asked.
const EVERY: Duration = Duration::from_secs(1);
/// How often the node list and the running version are looked at.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// Time for one exchange, connecting included.
const WITHIN: Duration = Duration::from_secs(3);
/// Between attempts with a gateway that fails (doubling), at most.
const MAX_WAIT: Duration = Duration::from_secs(30);
/// Before a gateway without the exchange is asked again.
const UNKNOWN_WAIT: Duration = Duration::from_secs(300);
/// Rounds of one exchange with a gateway that has more to tell than fits.
const ROUNDS: usize = 16;
/// Quota subjects kept (a gateway keeps 300,000).
const MAX_SUBJECTS: usize = 400_000;
/// How many of them, and of the rate limit keys of a second, one gateway
/// may bring in: what it makes up never takes the others' place.
const ONE_GATEWAYS_PART: usize = 2;
/// Said of a gateway that reports more callers than one's part.
const TOO_MANY: &str = "it reports more callers than are counted together; those beyond are counted by each gateway alone";
/// The primary gateway's name here: no node can have it.
const PRIMARY: &str = ":primary";

/// What a gateway of a process that ended counted, and what those running
/// do, for one quota subject.
#[derive(Debug, Default)]
struct Subject {
    /// The gateway that told of it first.
    from: u32,
    starts: [u64; 4],
    /// Counted by processes that are gone, or not yet known by name.
    gone: [u64; 4],
    /// By gateway.
    live: Vec<(u32, [u64; 4])>,
}

impl Subject {
    fn roll(&mut self, starts: &[u64; 4]) {
        for (w, start) in starts.iter().enumerate() {
            if self.starts[w] != *start {
                self.starts[w] = *start;
                self.gone[w] = 0;
                for (_, n) in &mut self.live {
                    n[w] = 0;
                }
            }
        }
    }

    fn running(&self, w: usize) -> u64 {
        self.live
            .iter()
            .fold(0, |sum: u64, (_, n)| sum.saturating_add(n[w]))
    }

    fn total(&self) -> [u64; 4] {
        std::array::from_fn(|w| self.gone[w].saturating_add(self.running(w)))
    }

    /// Counted by all but `gateway`.
    fn elsewhere(&self, gateway: u32) -> [u64; 4] {
        std::array::from_fn(|w| {
            self.live
                .iter()
                .filter(|(id, _)| *id != gateway)
                .fold(self.gone[w], |sum, (_, n)| sum.saturating_add(n[w]))
        })
    }

    /// The process of `gateway` ended: what it counted stays counted.
    fn retire(&mut self, gateway: u32) {
        if let Some(i) = self.live.iter().position(|(id, _)| *id == gateway) {
            let (_, n) = self.live.swap_remove(i);
            for (gone, n) in self.gone.iter_mut().zip(n) {
                *gone = gone.saturating_add(n);
            }
        }
    }

    /// `gateway` counted `own` and knows of `all`. `joining`: it has not
    /// told this panel anything before, so what it counted may already be
    /// in the sum others told of.
    fn told(&mut self, gateway: u32, own: [u64; 4], all: [u64; 4], joining: bool) {
        let before = self.total();
        match self.live.iter_mut().find(|(id, _)| *id == gateway) {
            Some((_, n)) => *n = own,
            None => self.live.push((gateway, own)),
        }
        for w in 0..4 {
            let running = self.running(w);
            let known = if joining {
                before[w].max(all[w])
            } else {
                running.saturating_add(self.gone[w]).max(all[w])
            };
            self.gone[w] = known.saturating_sub(running);
        }
    }
}

/// A gateway, as the ledger sees it.
#[derive(Debug, Default)]
struct Gateway {
    id: u32,
    /// Its process; empty before it answered.
    run: String,
    joining: bool,
    /// Subjects whose count elsewhere changed since it was told.
    quotas: HashSet<Arc<str>>,
    /// Those in the message that is under way.
    sent: Vec<Arc<str>>,
    /// What others let through since it was told.
    rates: HashMap<Arc<(String, String)>, u32>,
    /// How many of those each other gateway brought in.
    rates_from: HashMap<u32, usize>,
    /// Subjects it was the first to tell of.
    brought: usize,
    /// It answered last time.
    up: bool,
}

/// What the gateways counted.
#[derive(Debug)]
pub struct Ledger {
    /// Names this panel process.
    run: String,
    subjects: HashMap<Arc<str>, Subject>,
    gateways: HashMap<String, Gateway>,
    next: u32,
    swept: u64,
}

impl Ledger {
    pub fn new(run: String) -> Self {
        Self {
            run,
            subjects: HashMap::new(),
            gateways: HashMap::new(),
            next: 0,
            swept: 0,
        }
    }

    fn gateway(&mut self, name: &str) -> &mut Gateway {
        if !self.gateways.contains_key(name) {
            self.next += 1;
            let g = Gateway {
                id: self.next,
                ..Gateway::default()
            };
            self.gateways.insert(name.to_owned(), g);
        }
        self.gateways.entry(name.to_owned()).or_default()
    }

    /// The next message for `name`; `true`: another must follow.
    pub fn ask(&mut self, name: &str, now: u64, over: Duration) -> (Ask, bool) {
        self.sweep(now);
        let current = starts(now);
        let panel = self.run.clone();
        self.gateway(name);
        let Some(g) = self.gateways.get_mut(name) else {
            return (Ask::default(), false);
        };
        let mut ask = Ask {
            panel,
            over_ms: u32::try_from(over.as_millis()).unwrap_or(u32::MAX),
            ..Ask::default()
        };
        let next: Vec<Arc<str>> = g.quotas.iter().take(MAX_ENTRIES).cloned().collect();
        for subject in next {
            g.quotas.remove(&subject);
            let Some(s) = self.subjects.get_mut(&subject) else {
                continue;
            };
            s.roll(&current);
            let elsewhere = s.elsewhere(g.id);
            if elsewhere.iter().any(|n| *n > 0) {
                ask.quotas
                    .push(CountedElsewhere(subject.to_string(), now, elsewhere));
            }
            g.sent.push(subject);
        }
        let next: Vec<_> = g.rates.keys().take(MAX_ENTRIES).cloned().collect();
        for key in next {
            if let Some(n) = g.rates.remove(&key) {
                ask.rates.push(LetThrough(key.0.clone(), key.1.clone(), n));
            }
        }
        if g.rates.is_empty() {
            g.rates_from.clear();
        }
        let more = !g.quotas.is_empty() || !g.rates.is_empty();
        (ask, more)
    }

    /// `name` did not answer. Quota counts are told again; rate limits are
    /// about the last second, which is over by then.
    pub fn failed(&mut self, name: &str) {
        if let Some(g) = self.gateways.get_mut(name) {
            g.up = false;
            g.quotas.extend(g.sent.drain(..));
            g.rates.clear();
            g.rates_from.clear();
        }
    }

    /// `name` answered. `false`: it has more callers than are kept, and
    /// those beyond are counted by each gateway alone.
    pub fn told(&mut self, name: &str, answer: Answer, now: u64) -> bool {
        self.told_within(name, answer, now, MAX_SUBJECTS)
    }

    fn told_within(&mut self, name: &str, answer: Answer, now: u64, max: usize) -> bool {
        let mut all_kept = true;
        let current = starts(now);
        let g = self.gateway(name);
        g.up = true;
        g.sent.clear();
        let id = g.id;
        if g.run != answer.run {
            let restarted = !g.run.is_empty();
            g.run = answer.run;
            g.joining = !restarted;
            if restarted {
                for s in self.subjects.values_mut() {
                    s.roll(&current);
                    s.retire(id);
                }
            }
            // It knows nothing of the others yet.
            let all: HashSet<Arc<str>> = self.subjects.keys().cloned().collect();
            self.gateway(name).quotas = all;
        }
        let g = self.gateway(name);
        let (joining, mut brought) = (g.joining, g.brought);
        for CountedHere(subject, at, mut own, mut all) in answer.quotas {
            if subject.is_empty() || subject.len() > MAX_NAME {
                continue;
            }
            // Counts of a window that is over here (or not begun).
            for (w, then) in starts(at).into_iter().enumerate() {
                if then != current[w] {
                    (own[w], all[w]) = (0, 0);
                }
            }
            let subject: Arc<str> = subject.into();
            if !self.subjects.contains_key(&subject) {
                if self.subjects.len() >= max || brought >= max / ONE_GATEWAYS_PART {
                    all_kept = false;
                    continue;
                }
                brought += 1;
            }
            let s = self
                .subjects
                .entry(subject.clone())
                .or_insert_with(|| Subject {
                    from: id,
                    ..Subject::default()
                });
            s.roll(&current);
            let before = s.total();
            s.told(id, own, all, joining);
            if s.total() != before {
                for g in self.gateways.values_mut().filter(|g| g.id != id) {
                    g.quotas.insert(subject.clone());
                }
            }
        }
        self.gateway(name).brought = brought;
        for LetThrough(limiter, key, n) in answer.rates {
            if limiter.len() > MAX_NAME || key.len() > MAX_NAME {
                continue;
            }
            let key = Arc::new((limiter, key));
            for g in self.gateways.values_mut().filter(|g| g.id != id && g.up) {
                if let Some(sum) = g.rates.get_mut(&key) {
                    *sum = sum.saturating_add(n);
                } else {
                    let from = g.rates_from.entry(id).or_default();
                    if g.rates.len() < MAX_ENTRIES * 2
                        && *from < MAX_ENTRIES * 2 / ONE_GATEWAYS_PART
                    {
                        *from += 1;
                        g.rates.insert(key.clone(), n);
                    } else {
                        all_kept = false;
                    }
                }
            }
        }
        if !answer.more {
            self.gateway(name).joining = false;
        }
        all_kept
    }

    /// `name` is no gateway of this panel any more; what it counted stays
    /// counted.
    pub fn gone(&mut self, name: &str) {
        if let Some(g) = self.gateways.remove(name) {
            for s in self.subjects.values_mut() {
                s.retire(g.id);
            }
        }
    }

    /// Forgets subjects whose windows are all over, once a minute.
    fn sweep(&mut self, now: u64) {
        if now.saturating_sub(self.swept) < 60 {
            return;
        }
        self.swept = now;
        let current = starts(now);
        self.subjects.retain(|_, s| {
            s.roll(&current);
            s.total().iter().any(|n| *n > 0)
        });
        let mut brought: HashMap<u32, usize> = HashMap::new();
        for s in self.subjects.values() {
            *brought.entry(s.from).or_default() += 1;
        }
        for g in self.gateways.values_mut() {
            g.brought = brought.get(&g.id).copied().unwrap_or(0);
        }
    }
}

/// Whether a node's rate limits and quotas are counted with the others'.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimitsState {
    pub shared: bool,
    /// Why not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// How the last exchange with each gateway went; empty while there is
/// nothing to share.
#[derive(Debug, Default)]
pub struct Outcomes(Mutex<HashMap<String, LimitsState>>);

impl Outcomes {
    fn all(&self) -> std::sync::MutexGuard<'_, HashMap<String, LimitsState>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The node `name`'s; `None`: nothing to share, or not tried yet.
    pub fn of(&self, name: &str) -> Option<LimitsState> {
        self.all().get(name).cloned()
    }

    fn note(&self, name: &str, problem: Option<String>) {
        let new = LimitsState {
            shared: problem.is_none(),
            problem,
        };
        let shown = if name == PRIMARY {
            "the primary gateway"
        } else {
            name
        };
        let before = self.all().insert(name.to_owned(), new.clone());
        match (&new.problem, before.map(|b| b.shared)) {
            (Some(p), None | Some(true)) => {
                tracing::warn!(gateway = shown, problem = %p, "rate limits and quotas are not counted together with this gateway");
            }
            (None, None | Some(false)) => {
                tracing::info!(
                    gateway = shown,
                    "rate limits and quotas are counted together with this gateway"
                );
            }
            _ => {}
        }
    }
}

/// Why an exchange failed.
enum Failure {
    /// The gateway has no such thing (an older version, or the module is
    /// off).
    Unknown(String),
    Other(String),
}

/// The connection to one gateway.
async fn connect(st: &State, node: Option<&Node>) -> Result<Line, String> {
    let api: GatewayApi = match node {
        Some(n) => crate::nodes::api(&st.store, n).await?,
        None => st.gateway.clone(),
    };
    api.at_most(MAX_BYTES).line().await
}

fn unix_now() -> u64 {
    u64::try_from(crate::store::now()).unwrap_or(0)
}

fn with<T>(ledger: &Mutex<Ledger>, f: impl FnOnce(&mut Ledger) -> T) -> T {
    f(&mut ledger.lock().unwrap_or_else(|e| e.into_inner()))
}

/// One exchange over `line`, in as many messages as it takes. `false`: it
/// reported more callers than are counted together.
async fn exchange(
    ledger: &Mutex<Ledger>,
    name: &str,
    line: &mut Line,
    over: Duration,
) -> Result<bool, Failure> {
    let mut all_kept = true;
    for _ in 0..ROUNDS {
        let (ask, more) = with(ledger, |l| l.ask(name, unix_now(), over));
        let body = serde_json::to_vec(&ask).map_err(|e| Failure::Other(e.to_string()))?;
        let a = line.post(PATH, body).await.map_err(Failure::Other)?;
        match a.status.as_u16() {
            200 => {}
            404 | 405 | 409 => {
                return Err(Failure::Unknown(a.error().unwrap_or_else(|| {
                    "its version does not exchange counts; update it".to_owned()
                })));
            }
            s => return Err(Failure::Other(format!("answered {s}"))),
        }
        let answer: Answer = serde_json::from_slice(&a.body)
            .map_err(|_| Failure::Other("an answer that cannot be read".to_owned()))?;
        let again = more || answer.more;
        all_kept &= with(ledger, |l| l.told(name, answer, unix_now()));
        if !again {
            break;
        }
    }
    Ok(all_kept)
}

/// Exchanges counts with one gateway for as long as it is polled.
async fn keep_up(
    st: Arc<State>,
    ledger: Arc<Mutex<Ledger>>,
    name: String,
    node: Option<Node>,
    every: Duration,
) {
    let mut line: Option<Line> = None;
    let mut last = Instant::now();
    let mut failures: u32 = 0;
    loop {
        let started = Instant::now();
        let over = started.duration_since(last);
        let once = async {
            if line.is_none() {
                line = Some(connect(&st, node.as_ref()).await.map_err(Failure::Other)?);
            }
            match &mut line {
                Some(l) => exchange(&ledger, &name, l, over.max(every)).await,
                None => Ok(true),
            }
        };
        let done = tokio::time::timeout(WITHIN, once)
            .await
            .unwrap_or_else(|_| {
                Err(Failure::Other(format!(
                    "no answer within {} s",
                    WITHIN.as_secs()
                )))
            });
        let wait = match done {
            Ok(all_kept) => {
                failures = 0;
                last = started;
                let problem = (!all_kept).then(|| TOO_MANY.to_owned());
                st.store.shared_usage.note(&name, problem);
                every.saturating_sub(started.elapsed())
            }
            Err(f) => {
                line = None;
                with(&ledger, |l| l.failed(&name));
                failures = failures.saturating_add(1);
                match f {
                    Failure::Unknown(e) => {
                        st.store.shared_usage.note(&name, Some(e));
                        UNKNOWN_WAIT
                    }
                    // Once may be a restart, or a connection it closed.
                    Failure::Other(_) if failures == 1 => every,
                    Failure::Other(e) => {
                        let e = match &node {
                            Some(n) if !n.token_file.is_empty() => {
                                e.replace(&n.token_file, "its token file")
                            }
                            _ => e,
                        };
                        st.store.shared_usage.note(&name, Some(e));
                        every
                            .saturating_mul(1 << failures.min(6))
                            .min(MAX_WAIT.max(every))
                    }
                }
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// A running [`keep_up`], stopped when dropped.
struct Running {
    node: Option<Node>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Keeps every gateway's counts together (see the module comment).
pub async fn schedule(st: Arc<State>) {
    run(st, EVERY, LOOK_EVERY).await;
}

/// [`schedule`] with its own pace (tests).
pub async fn run(st: Arc<State>, every: Duration, look_every: Duration) {
    use ring::rand::SecureRandom as _;
    let mut id = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut id).is_err() {
        id = crate::store::now()
            .to_be_bytes()
            .repeat(2)
            .try_into()
            .unwrap_or(id);
    }
    let ledger = Arc::new(Mutex::new(Ledger::new(hex::encode(id))));
    let mut running: HashMap<String, Running> = HashMap::new();
    // Whether a version has something to count: read once per version.
    let mut counts: Option<(i64, bool)> = None;
    loop {
        match wanted(&st, &mut counts).await {
            Ok(wanted) => {
                running.retain(|name, r| {
                    let keep = wanted.get(name).is_some_and(|n| *n == r.node);
                    if !wanted.contains_key(name) {
                        with(&ledger, |l| l.gone(name));
                        st.store.shared_usage.all().remove(name);
                    } else if !keep {
                        // Asked anew with its new address or certificate.
                        with(&ledger, |l| l.failed(name));
                    }
                    keep
                });
                for (name, node) in wanted {
                    running.entry(name.clone()).or_insert_with(|| Running {
                        node: node.clone(),
                        task: tokio::spawn(keep_up(st.clone(), ledger.clone(), name, node, every)),
                    });
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not read the node list"),
        }
        tokio::time::sleep(look_every).await;
    }
}

/// The gateways whose counts belong together: none, unless there are nodes
/// and the running version counts something.
async fn wanted(
    st: &State,
    counts: &mut Option<(i64, bool)>,
) -> crate::store::Result<HashMap<String, Option<Node>>> {
    let nodes = st.store.nodes().await?;
    if nodes.is_empty() {
        return Ok(HashMap::new());
    }
    let Some(version) = st.store.current_version().await? else {
        return Ok(HashMap::new());
    };
    let any = match *counts {
        Some((v, any)) if v == version => any,
        _ => {
            let any = st
                .store
                .version_document(version)
                .await?
                .and_then(|d| GatewayConfig::from_stored_json(d.as_bytes()).ok())
                .is_some_and(|(c, _)| c.counts_requests());
            *counts = Some((version, any));
            any
        }
    };
    if !any {
        return Ok(HashMap::new());
    }
    Ok(nodes
        .into_iter()
        .map(|n| (n.name.clone(), Some(n)))
        .chain([(PRIMARY.to_owned(), None)])
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_797_157_230;

    fn here(subject: &str, own: u64, all: u64) -> CountedHere {
        CountedHere(subject.into(), T, [0, 0, 0, own], [0, 0, 0, all])
    }

    fn answer(run: &str, quotas: Vec<CountedHere>) -> Answer {
        Answer {
            run: run.into(),
            quotas,
            ..Answer::default()
        }
    }

    /// What `name` is told of `subject`'s month.
    fn asked(l: &mut Ledger, name: &str, subject: &str) -> Option<u64> {
        let (ask, more) = l.ask(name, T, EVERY);
        assert!(!more);
        ask.quotas.iter().find(|c| c.0 == subject).map(|c| c.2[3])
    }

    #[test]
    fn each_gateway_is_told_what_the_others_counted() {
        let mut l = Ledger::new("p1".into());
        for g in ["a", "b", "c"] {
            assert_eq!(asked(&mut l, g, "c:x"), None);
            l.told(g, answer(g, vec![]), T);
        }
        l.told("a", answer("a", vec![here("c:x", 5, 5)]), T);
        l.told("b", answer("b", vec![here("c:x", 7, 7)]), T);
        assert_eq!(asked(&mut l, "a", "c:x"), Some(7));
        assert_eq!(asked(&mut l, "b", "c:x"), Some(5));
        assert_eq!(asked(&mut l, "c", "c:x"), Some(12));
        // Told once; again when the message was lost.
        for g in ["a", "b"] {
            l.told(g, answer(g, vec![]), T);
        }
        assert_eq!(asked(&mut l, "a", "c:x"), None);
        l.failed("c");
        assert_eq!(asked(&mut l, "c", "c:x"), Some(12));
        // A gateway's own news is not told to itself.
        l.told("a", answer("a", vec![here("c:x", 6, 13)]), T);
        assert_eq!(asked(&mut l, "a", "c:x"), None);
        assert_eq!(asked(&mut l, "b", "c:x"), Some(6));
    }

    /// A gateway that makes callers up fills its own part, never the
    /// others', and its state says so.
    #[test]
    fn one_gateway_cannot_fill_the_tables() {
        let mut l = Ledger::new("p1".into());
        let made_up = |n: usize| (0..n).map(|i| here(&format!("c:{i}"), 1, 1)).collect();
        assert!(l.told_within("a", answer("a", made_up(5)), T, 10));
        assert!(!l.told_within("a", answer("a", made_up(6)), T, 10));
        assert!(
            l.told_within("a", answer("a", made_up(5)), T, 10),
            "known ones"
        );
        let others = (0..5).map(|i| here(&format!("d:{i}"), 2, 2)).collect();
        assert!(l.told_within("b", answer("b", others), T, 10));
        assert_eq!(asked(&mut l, "a", "d:4"), Some(2));
        assert!(!l.told_within("b", answer("b", vec![here("d:9", 2, 2)]), T, 10));
        // What is over makes room again.
        let later = T + 32 * 86_400;
        l.sweep(later);
        assert!(l.subjects.is_empty() && l.gateways.values().all(|g| g.brought == 0));

        // The same for the callers of a second.
        let mut l = Ledger::new("p1".into());
        for g in ["a", "b", "c"] {
            assert!(l.told(g, answer(g, vec![]), T));
        }
        let news = |run: &str, n: usize| Answer {
            rates: (0..n)
                .map(|i| LetThrough("r".into(), format!("{run}{i}"), 1))
                .collect(),
            ..answer(run, vec![])
        };
        assert!(!l.told("a", news("a", MAX_ENTRIES + 1), T));
        assert!(l.told("b", news("b", MAX_ENTRIES), T));
        assert_eq!(l.gateways["c"].rates.len(), 2 * MAX_ENTRIES);
        while l.ask("c", T, EVERY).1 {}
        assert!(l.gateways["c"].rates_from.is_empty());
        assert!(l.told("a", news("a", 10), T) || !l.gateways["b"].rates.is_empty());
    }

    #[test]
    fn restarts_and_departures_lose_nothing_and_count_nothing_twice() {
        let mut l = Ledger::new("p1".into());
        l.told("a", answer("a1", vec![here("c:x", 500, 500)]), T);
        l.told("b", answer("b1", vec![here("c:x", 100, 100)]), T);
        assert_eq!(asked(&mut l, "b", "c:x"), Some(500));
        // `a` starts again: it kept the sum in its state directory, and
        // counts from zero.
        l.told("a", answer("a2", vec![here("c:x", 3, 603)]), T);
        assert_eq!(asked(&mut l, "a", "c:x"), Some(600));
        assert_eq!(asked(&mut l, "b", "c:x"), Some(503));
        // Without its state it is told what it counted itself.
        l.told("a", answer("a3", vec![here("c:x", 1, 1)]), T);
        assert_eq!(asked(&mut l, "a", "c:x"), Some(603));
        // A gateway that is taken away.
        l.gone("a");
        l.told("b", answer("b1", vec![here("c:x", 101, 604)]), T);
        l.told("c", answer("c1", vec![]), T);
        // 500 + 3 + 1 by the three processes of `a`, 101 by `b`.
        assert_eq!(asked(&mut l, "c", "c:x"), Some(605));

        // Another panel process learns the sum from the gateways, in
        // whatever order they tell it.
        for order in [["b", "c"], ["c", "b"]] {
            let mut l = Ledger::new("p2".into());
            for g in order {
                let own = if g == "b" { 101 } else { 0 };
                let mut first = answer(g, vec![here("c:x", own, 605)]);
                first.more = true;
                l.told(g, first, T);
                l.told(g, answer(g, vec![here("c:y", own, own)]), T);
            }
            // The sum is not added up twice; `b` said it knows it.
            assert_eq!(l.subjects["c:x"].total()[3], 605, "{order:?}");
            let _ = (l.ask("b", T, EVERY), l.ask("c", T, EVERY));
            assert_eq!(asked(&mut l, "c", "c:y"), None);
            // From here on every count is new.
            l.told("c", answer("c", vec![here("c:x", 10, 615)]), T);
            assert_eq!(asked(&mut l, "b", "c:x"), Some(514), "{order:?}");
        }
        // Gateways that counted alone so far: the counts add up.
        let mut l = Ledger::new("p3".into());
        l.told("a", answer("a", vec![here("c:x", 50, 50)]), T);
        l.told("b", answer("b", vec![here("c:x", 40, 40)]), T);
        assert_eq!(asked(&mut l, "a", "c:x"), Some(40));
        assert_eq!(asked(&mut l, "b", "c:x"), Some(50));
    }

    #[test]
    fn windows_end_and_subjects_are_forgotten() {
        let mut l = Ledger::new("p".into());
        l.told("a", answer("a", vec![]), T);
        let minute = |at: u64, n: u64| CountedHere("c:x".into(), at, [n, 0, 0, 0], [n, 0, 0, 0]);
        l.told("b", answer("b", vec![minute(T, 9)]), T);
        // Counted in a minute that is over when it is told.
        let late = |l: &mut Ledger| {
            let (ask, _) = l.ask("a", T + 60, EVERY);
            ask.quotas.len()
        };
        assert_eq!(late(&mut l), 0);
        l.told("b", answer("b", vec![minute(T, 9)]), T + 61);
        assert_eq!(late(&mut l), 0);
        assert!(!l.subjects.is_empty());
        let _ = l.ask("a", T + 200, EVERY);
        assert!(l.subjects.is_empty());
    }

    #[test]
    fn rates_reach_the_others_once_and_only_those_that_answer() {
        let mut l = Ledger::new("p".into());
        for g in ["a", "b", "c"] {
            l.told(g, answer(g, vec![]), T);
        }
        l.failed("c");
        let mut news = answer("a", vec![]);
        news.rates = vec![LetThrough("t\0r".into(), "192.0.2.1".into(), 4)];
        l.told("a", news.clone(), T);
        l.told("a", news, T);
        let rates = |l: &mut Ledger, g: &str| l.ask(g, T, EVERY).0.rates;
        assert_eq!(rates(&mut l, "a"), []);
        assert_eq!(
            rates(&mut l, "b"),
            [LetThrough("t\0r".into(), "192.0.2.1".into(), 8)]
        );
        assert_eq!(rates(&mut l, "b"), []);
        assert_eq!(rates(&mut l, "c"), []);
    }

    #[test]
    fn many_subjects_go_in_several_messages() {
        let mut l = Ledger::new("p".into());
        l.told("a", answer("a", vec![]), T);
        let many: Vec<_> = (0..MAX_ENTRIES + 5)
            .map(|i| here(&format!("c:{i}"), 1, 1))
            .collect();
        l.told("b", answer("b", many), T);
        let (first, more) = l.ask("a", T, EVERY);
        assert_eq!((first.quotas.len(), more), (MAX_ENTRIES, true));
        l.told("a", answer("a", vec![]), T);
        let (rest, more) = l.ask("a", T, EVERY);
        assert_eq!((rest.quotas.len(), more), (5, false));
    }
}
