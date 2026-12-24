//! Brute-force protection for login endpoints.
//!
//! A route's guard counts login attempts per client (IPv4 address, IPv6
//! /64): every `POST` to a counted path, and every wrong name and password
//! the gateway itself checks (basic auth, a directory). An application's
//! answer is not used to tell a good login from a bad one: WordPress
//! redirects for other things than a good login (`?action=postpass`),
//! Laravel redirects after a failed one. After `max_failures` attempts
//! within `window_seconds` the client is refused with 429 on those paths
//! (and wherever the route asks for a password, before any is checked) for
//! `ban_seconds`; the rest of the site stays reachable.
//!
//! What the gateway checks itself is counted before the check
//! ([`Guard::attempt`]): a client has no more passwords being checked than
//! it has failures left, so many at once are not more guesses. The check
//! goes on when the client hangs up, so that one it does not wait for is a
//! guess all the same, and a right one is none. A right password takes back
//! the failures of that name only: an account of one's own gives no more
//! guesses at another's. The same wrong password for the same name again is
//! no new guess: a device that still has an old one does not get everybody
//! behind its address refused.
//!
//! Counts survive configuration reloads. They belong to the tenant and
//! route, those of a directory's passwords to the directory, whichever
//! route asks for them, by the strictest numbers of these routes. The table is bounded: when full, expired entries
//! are swept (at most once a second), else a client that is not refused
//! makes room.

use crate::limits::client_key;
use ployrix_gateway_config::LoginGuard as Settings;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Clients tracked per route.
const MAX_CLIENTS: usize = 100_000;

/// A full table is swept at most this often.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Names a client's failures are told apart by; those of further names are
/// not taken back.
const MAX_NAMES: usize = 16;

/// A client's latest wrong guesses that are known again.
const MAX_GUESSES: usize = 16;

/// Longest wait for a client's other passwords to be checked.
const TURN_WAIT: Duration = Duration::from_secs(10);

/// How many failures in what time are too many, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Numbers {
    max_failures: u32,
    window: Duration,
    ban: Duration,
}

impl From<&Settings> for Numbers {
    fn from(s: &Settings) -> Self {
        Self {
            max_failures: s.max_failures,
            window: Duration::from_secs(u64::from(s.window_seconds)),
            ban: Duration::from_secs(u64::from(s.ban_seconds)),
        }
    }
}

impl Numbers {
    /// What is refused by one of the two is refused by the result.
    pub fn strictest(self, other: Self) -> Self {
        Self {
            max_failures: self.max_failures.min(other.max_failures),
            window: self.window.max(other.window),
            ban: self.ban.max(other.ban),
        }
    }
}

#[derive(Debug)]
struct Entry {
    failures: u32,
    /// Which of them were for which name (by its hash).
    names: Vec<(u64, u32)>,
    /// The latest wrong guesses: a hash of name and password each, under
    /// the process's own random key.
    guesses: std::collections::VecDeque<u64>,
    since: Instant,
    banned_until: Option<Instant>,
    /// Passwords being checked now.
    pending: u32,
    /// Rung when one of them is done; made by the first to wait.
    done: Option<Arc<Notify>>,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            names: Vec::new(),
            guesses: std::collections::VecDeque::new(),
            since: now,
            banned_until: None,
            pending: 0,
            done: None,
        }
    }

    fn banned(&self, now: Instant) -> Option<Duration> {
        self.banned_until?
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
    }

    /// Starts over once the window or the refusal has passed.
    fn renew(&mut self, window: Duration, now: Instant) {
        let over = match self.banned_until {
            Some(until) => until <= now,
            None => now.duration_since(self.since) >= window,
        };
        if over {
            self.failures = 0;
            self.names.clear();
            self.guesses.clear();
            self.since = now;
            self.banned_until = None;
        }
    }
}

/// The counts of one route or directory, kept across reloads.
#[derive(Debug, Default)]
pub struct State {
    clients: Mutex<Clients>,
    names: std::hash::RandomState,
}

#[derive(Debug, Default)]
struct Clients {
    map: HashMap<IpAddr, Entry>,
    swept: Option<Instant>,
}

/// A route's guard: its settings and its (lasting) counts.
#[derive(Debug)]
pub struct Guard {
    /// Counted login paths.
    paths: Box<[Box<str>]>,
    /// Closed while refused, never counted.
    closed: Box<[Box<str>]>,
    numbers: Numbers,
    state: Arc<State>,
    /// Counts the passwords of a directory, for all routes that ask for
    /// them; without one they are in `state`.
    passwords: Option<(Arc<State>, Numbers)>,
}

/// How a password that was checked turned out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Right,
    Wrong,
    /// It could not be checked.
    Unknown,
}

/// A client's place among the passwords being checked. Whoever checks one
/// holds it until the outcome is known, also when nobody waits for that any
/// more; given up without one it counts as nothing.
#[derive(Debug)]
pub struct Attempt {
    state: Arc<State>,
    client: IpAddr,
    name: u64,
    guess: u64,
    numbers: Numbers,
    outcome: Outcome,
    /// The client was wrong with the same guess before.
    repeated: bool,
    /// The table had room for the client.
    counted: bool,
}

impl Attempt {
    pub fn end(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }

    /// Whether the client's same guess was wrong before (in the window).
    pub fn repeated(&self) -> bool {
        self.repeated
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if self.counted {
            self.settle(Instant::now());
        }
    }
}

impl Attempt {
    fn settle(&self, now: Instant) {
        let mut clients = self.state.lock();
        let Some(e) = clients.map.get_mut(&self.client) else {
            return;
        };
        e.pending = e.pending.saturating_sub(1);
        e.renew(self.numbers.window, now);
        match self.outcome {
            Outcome::Right => {
                if let Some(i) = e.names.iter().position(|(n, _)| *n == self.name) {
                    let (_, failures) = e.names.swap_remove(i);
                    e.failures = e.failures.saturating_sub(failures);
                }
            }
            Outcome::Wrong if e.guesses.contains(&self.guess) => {}
            Outcome::Wrong => {
                if e.guesses.len() >= MAX_GUESSES {
                    e.guesses.pop_front();
                }
                e.guesses.push_back(self.guess);
                self.state
                    .failed(e, self.client, Some(self.name), self.numbers, now);
            }
            Outcome::Unknown => {}
        }
        if let Some(done) = &e.done {
            done.notify_waiters();
        }
        if e.pending == 0 {
            e.done = None;
            if e.failures == 0 && e.guesses.is_empty() && e.banned_until.is_none() {
                clients.map.remove(&self.client);
            }
        }
    }
}

/// Whose passwords a check counts.
#[derive(Debug, Clone, Copy)]
pub struct Watch<'a> {
    pub guard: &'a Guard,
    pub client: IpAddr,
}

impl Watch<'_> {
    /// See [`Guard::attempt`].
    pub async fn attempt(
        &self,
        name: &str,
        secret: impl std::hash::Hash,
    ) -> Result<Attempt, Duration> {
        self.guard.attempt(self.client, name, secret).await
    }
}

/// What a client gets that tried too often.
pub(crate) fn refused(wait: Duration) -> http::Response<crate::client::Body> {
    let mut r = crate::proxy::status(http::StatusCode::TOO_MANY_REQUESTS);
    r.headers_mut().insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from(wait.as_secs().max(1)),
    );
    r
}

impl State {
    fn lock(&self) -> std::sync::MutexGuard<'_, Clients> {
        self.clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn banned(&self, client: IpAddr, now: Instant) -> Option<Duration> {
        self.lock().map.get(&client)?.banned(now)
    }

    fn failed(&self, e: &mut Entry, client: IpAddr, name: Option<u64>, n: Numbers, now: Instant) {
        e.failures = e.failures.saturating_add(1);
        if let Some(name) = name {
            if let Some((_, failures)) = e.names.iter_mut().find(|(n, _)| *n == name) {
                *failures = failures.saturating_add(1);
            } else if e.names.len() < MAX_NAMES {
                e.names.push((name, 1));
            }
        }
        if e.failures >= n.max_failures && e.banned_until.is_none() {
            e.banned_until = Some(now + n.ban);
            tracing::warn!(%client, failures = e.failures, "login guard: client refused");
        }
    }
}

impl Clients {
    /// The client's entry; `None` when the table has no room for it.
    fn entry(&mut self, client: IpAddr, window: Duration, now: Instant) -> Option<&mut Entry> {
        if !self.map.contains_key(&client) && self.map.len() >= MAX_CLIENTS {
            if self
                .swept
                .is_none_or(|t| now.duration_since(t) >= SWEEP_EVERY)
            {
                self.swept = Some(now);
                self.map.retain(|_, e| {
                    e.pending > 0
                        || match e.banned_until {
                            Some(u) => u > now,
                            None => now.duration_since(e.since) < window,
                        }
                });
            }
            if self.map.len() >= MAX_CLIENTS {
                // Room for the newcomer: a client that is not refused goes
                // (a refused one stays refused).
                let victim = self
                    .map
                    .iter()
                    .find(|(_, e)| e.banned_until.is_none() && e.pending == 0)
                    .map(|(k, _)| *k);
                let Some(victim) = victim else {
                    tracing::warn!(
                        "login guard table full of refused clients ({MAX_CLIENTS}); not counted"
                    );
                    return None;
                };
                self.map.remove(&victim);
            }
        }
        let e = self.map.entry(client).or_insert_with(|| Entry::new(now));
        e.renew(window, now);
        Some(e)
    }
}

impl Guard {
    /// `passwords`: the counts of the directory the route asks, and the
    /// numbers they go by.
    pub fn new(s: &Settings, state: Arc<State>, passwords: Option<(Arc<State>, Numbers)>) -> Self {
        let mut paths: Vec<Box<str>> = s.paths.iter().map(|p| p.as_str().into()).collect();
        let mut closed: Vec<Box<str>> = Vec::new();
        if let Some(p) = s.preset {
            paths.extend(p.paths().iter().map(|p| (*p).into()));
            closed.extend(p.closed_paths().iter().map(|p| (*p).into()));
        }
        Self {
            paths: paths.into(),
            closed: closed.into(),
            numbers: s.into(),
            state,
            passwords,
        }
    }

    /// Whether a `POST` to this path is a counted login attempt. The path
    /// is compared percent-decoded, with repeated and trailing slashes
    /// removed, as a file server would resolve it; `/index.php/login` is
    /// also `/login` (front controllers route the part after the script).
    pub fn counts(&self, raw_path: &str) -> bool {
        matches(&self.paths, raw_path)
    }

    /// Whether a refused client is kept from this path.
    pub fn covers(&self, raw_path: &str) -> bool {
        matches(&self.paths, raw_path) || matches(&self.closed, raw_path)
    }

    /// How long the client stays refused, if it is.
    pub fn banned(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let client = client_key(ip);
        let states = [Some(&self.state), self.passwords.as_ref().map(|p| &p.0)];
        states
            .into_iter()
            .flatten()
            .filter_map(|s| s.banned(client, now))
            .max()
    }

    /// Counts a `POST` to a login path.
    pub fn posted(&self, ip: IpAddr, now: Instant) {
        let client = client_key(ip);
        let mut clients = self.state.lock();
        if let Some(e) = clients.entry(client, self.numbers.window, now) {
            self.state.failed(e, client, None, self.numbers, now);
        }
    }

    /// Waits until the client may have one more password checked, `name`'s.
    /// `secret` is all a right one depends on: the same again is the same
    /// guess. `Err`: it may not, for so long.
    pub async fn attempt(
        &self,
        ip: IpAddr,
        name: &str,
        secret: impl std::hash::Hash,
    ) -> Result<Attempt, Duration> {
        use std::hash::BuildHasher;
        let client = client_key(ip);
        let hashes = &self.password_counts().0.names;
        let what = (hashes.hash_one(name), hashes.hash_one((name, secret)));
        let wait = tokio::time::sleep(TURN_WAIT);
        tokio::pin!(wait);
        loop {
            let done = match self.reserve(client, what, Instant::now()) {
                Turn::Go(attempt) => return Ok(attempt),
                Turn::Refused(left) => return Err(left),
                Turn::Wait(done) => done,
            };
            tokio::select! {
                () = done => {}
                () = &mut wait => return Err(Duration::from_secs(1)),
            }
        }
    }

    /// Where passwords are counted, and by which numbers.
    fn password_counts(&self) -> (&Arc<State>, Numbers) {
        match &self.passwords {
            Some((state, numbers)) => (state, *numbers),
            None => (&self.state, self.numbers),
        }
    }

    fn reserve(&self, client: IpAddr, (name, guess): (u64, u64), now: Instant) -> Turn {
        let (state, numbers) = self.password_counts();
        let attempt = |repeated, counted| Attempt {
            state: state.clone(),
            client,
            name,
            guess,
            numbers,
            outcome: Outcome::Unknown,
            repeated,
            counted,
        };
        let mut clients = state.lock();
        let Some(e) = clients.entry(client, numbers.window, now) else {
            return Turn::Go(attempt(false, false));
        };
        if let Some(left) = e.banned(now) {
            return Turn::Refused(left);
        }
        if e.failures.saturating_add(e.pending) < numbers.max_failures {
            e.pending += 1;
            return Turn::Go(attempt(e.guesses.contains(&guess), true));
        }
        if e.pending == 0 {
            // Counted when more of them were allowed.
            e.banned_until = Some(now + numbers.ban);
            return Turn::Refused(numbers.ban);
        }
        let done = e.done.get_or_insert_default().clone();
        // Listening before the table is unlocked: no end is missed.
        let mut done = Box::pin(done.notified_owned());
        done.as_mut().enable();
        Turn::Wait(done)
    }
}

/// What a client that wants a password checked gets.
enum Turn {
    Go(Attempt),
    Refused(Duration),
    Wait(std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>),
}

fn matches(list: &[Box<str>], raw_path: &str) -> bool {
    let p = normalize(raw_path);
    // `/dir/<script>.php/<rest>` is routed by the script as `/<rest>`, or
    // as `/dir/<rest>` when the application lives in `/dir`.
    let routed = crate::router::front_routed(&p);
    list.iter().any(|g| {
        **g == *p
            || routed.is_some_and(|(dir, rest)| {
                **g == *rest
                    || g.strip_prefix(dir)
                        .is_some_and(|tail| !dir.is_empty() && tail == rest)
            })
    })
}

/// Lasting guard counts by tenant and route, or by directory.
#[derive(Debug, Default)]
pub struct Registry {
    states: Mutex<HashMap<String, Arc<State>>>,
}

impl Registry {
    /// The counts under this key, made on first use.
    pub fn state(&self, key: String) -> Arc<State> {
        match self.states.lock() {
            Ok(mut m) => m.entry(key).or_default().clone(),
            Err(_) => Arc::default(),
        }
    }

    /// The key of a directory's counts; no tenant's name is empty.
    pub fn directory(id: &str) -> String {
        format!("\u{0}directory\u{0}{id}")
    }

    /// The key of a route's counts.
    pub fn route(tenant: &str, route: &str) -> String {
        format!("{tenant}\u{0}{route}")
    }

    /// Routes and directories with counts kept now.
    pub fn routes(&self) -> usize {
        self.states.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Forgets routes and directories that are gone (`keep`: keys in use).
    pub fn retain(&self, keep: &std::collections::HashSet<String>) {
        if let Ok(mut m) = self.states.lock() {
            m.retain(|k, _| keep.contains(k));
        }
    }
}

/// A request path as a file server resolves it: percent-decoded, one
/// slash per separator, no trailing slash. Also used by the cache's
/// bypass rules.
pub(crate) fn normalize(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            i += 3;
            h * 16 + l
        } else {
            i += 1;
            b[i - 1]
        };
        if c == b'/' && out.last() == Some(&b'/') {
            continue;
        }
        out.push(c);
    }
    // As routes read it: `/login;jsessionid=1` and `/;x/login` are
    // `/login` to a servlet container.
    let merged = String::from_utf8_lossy(&out);
    let mut read = crate::router::match_path(&merged).into_owned();
    while read.len() > 1 && read.ends_with('/') {
        read.pop();
    }
    read
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(max: u32) -> Guard {
        Guard::new(
            &Settings {
                preset: Some(ployrix_gateway_config::LoginPreset::Wordpress),
                paths: vec!["/login".into()],
                max_failures: max,
                window_seconds: 60,
                ban_seconds: 120,
            },
            Arc::default(),
            None,
        )
    }

    /// A name and the `n`th password for it, as `reserve` takes them.
    fn what(g: &Guard, name: &str, n: u32) -> (u64, u64) {
        use std::hash::BuildHasher;
        let hashes = &g.password_counts().0.names;
        (hashes.hash_one(name), hashes.hash_one((name, n)))
    }

    /// `name`'s `n`th password checked at `t`.
    fn guessed(g: &Guard, ip: IpAddr, name: &str, n: u32, right: bool, t: Instant) {
        let Turn::Go(mut a) = g.reserve(client_key(ip), what(g, name, n), t) else {
            panic!("{ip} may not try {name}");
        };
        a.outcome = if right {
            Outcome::Right
        } else {
            Outcome::Wrong
        };
        a.settle(t);
        a.counted = false;
    }

    /// A password of `name` that was not tried before.
    fn tried(g: &Guard, ip: IpAddr, name: &str, right: bool, t: Instant) {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        guessed(g, ip, name, n, right, t);
    }

    #[test]
    fn paths_are_compared_as_a_file_server_resolves_them() {
        let g = guard(3);
        for p in [
            "/wp-login.php",
            "//wp-login.php",
            "/wp-login.php/",
            "/wp%2Dlogin.php",
            "/%77p-login.php",
            "/login",
            "/index.php/login",
            "/INDEX.PHP//login/",
            "/blog/index.php/login",
            "/blog/index.php/wp-login.php",
        ] {
            assert!(g.counts(p) && g.covers(p), "{p}");
        }
        assert!(g.covers("/xmlrpc.php") && !g.counts("/xmlrpc.php"));
        for p in [
            "/",
            "/wp-admin/",
            "/wp-login.phpx",
            "/WP-LOGIN.PHP",
            "/login/x",
            "/docs/login",
        ] {
            assert!(!g.covers(p), "{p}");
        }
    }

    #[test]
    fn failures_ban_and_bans_expire() {
        let g = guard(3);
        let t = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        tried(&g, a, "ali", false, t);
        tried(&g, a, "ali", false, t);
        tried(&g, a, "ali", true, t);
        tried(&g, a, "ali", false, t);
        tried(&g, a, "ali", false, t);
        assert_eq!(g.banned(a, t), None, "the right password cleared the count");
        tried(&g, a, "ali", false, t);
        assert_eq!(g.banned(a, t), Some(Duration::from_secs(120)));
        assert!(matches!(
            g.reserve(client_key(a), what(&g, "ali", 0), t),
            Turn::Refused(_)
        ));
        assert_eq!(g.banned(a, t + Duration::from_secs(120)), None);
        // Another address of the same /64 shares the count.
        for _ in 0..3 {
            g.posted(b, t);
        }
        assert!(g.banned("2001:db8::2".parse().unwrap(), t).is_some());
        // Failures spread beyond the window do not add up.
        let c: IpAddr = "192.0.2.3".parse().unwrap();
        for i in 0..5u64 {
            g.posted(c, t + Duration::from_secs(61 * i));
        }
        assert_eq!(g.banned(c, t + Duration::from_secs(300)), None);
    }

    #[test]
    fn an_account_of_ones_own_gives_no_more_guesses_at_anothers() {
        let g = guard(4);
        let t = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for i in 0..3 {
            assert_eq!(g.banned(ip, t), None, "{i}");
            tried(&g, ip, "boss", false, t);
            tried(&g, ip, "mine", true, t);
        }
        // Nor is what was posted to a login page taken back.
        g.posted(ip, t);
        assert!(g.banned(ip, t).is_some());
        // Beyond the names told apart, failures stay.
        let g = guard(100);
        for i in 0..40 {
            tried(&g, ip, &format!("u{i}"), false, t);
        }
        for i in 0..40 {
            tried(&g, ip, &format!("u{i}"), true, t);
        }
        let left = g.state.lock().map[&ip].failures;
        assert_eq!(left, 40 - MAX_NAMES as u32);
    }

    #[test]
    fn a_check_without_an_outcome_counts_nothing() {
        let g = guard(1);
        let t = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let go = || match g.reserve(client_key(ip), what(&g, "ali", 1), t) {
            Turn::Go(a) => a,
            _ => panic!("not refused yet"),
        };
        drop(go());
        go().end(Outcome::Unknown);
        assert!(g.state.lock().map.is_empty(), "nothing is kept of it");
        go().end(Outcome::Wrong);
        assert!(g.banned(ip, Instant::now()).is_some());
    }

    #[test]
    fn the_same_wrong_password_again_is_no_new_guess() {
        let g = guard(3);
        let t = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let repeated = |name: &str, n| match g.reserve(client_key(ip), what(&g, name, n), t) {
            Turn::Go(a) => a.repeated(),
            _ => panic!("not refused yet"),
        };
        assert!(!repeated("ali", 7));
        for _ in 0..20 {
            guessed(&g, ip, "ali", 7, false, t);
        }
        assert!(repeated("ali", 7) && !repeated("ali", 8) && !repeated("ayse", 7));
        guessed(&g, ip, "ayse", 7, false, t);
        assert_eq!(g.banned(ip, t), None);
        guessed(&g, ip, "ali", 8, false, t);
        assert!(g.banned(ip, t).is_some());
        // Those of long ago are told apart no more, and count again.
        let g = guard(1000);
        for n in 0..=MAX_GUESSES as u32 {
            guessed(&g, ip, "ali", n, false, t);
        }
        guessed(&g, ip, "ali", 0, false, t);
        assert_eq!(g.state.lock().map[&ip].failures, MAX_GUESSES as u32 + 2);
    }

    /// However many come at once, no more are checked than failures are
    /// left, and right ones all get through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn many_at_once_are_not_more_guesses() {
        for right in [false, true] {
            let g = Arc::new(guard(5));
            let ip: IpAddr = "192.0.2.1".parse().unwrap();
            let checked = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let now = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let tasks: Vec<_> = (0..200)
                .map(|i| {
                    let (g, checked, now) = (g.clone(), checked.clone(), now.clone());
                    tokio::spawn(async move {
                        use std::sync::atomic::Ordering::SeqCst;
                        let a = g.attempt(ip, "ali", i).await?;
                        checked.fetch_add(1, SeqCst);
                        assert!(now.fetch_add(1, SeqCst) < 5);
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        now.fetch_sub(1, SeqCst);
                        a.end(if right {
                            Outcome::Right
                        } else {
                            Outcome::Wrong
                        });
                        Ok::<_, Duration>(())
                    })
                })
                .collect();
            let mut refused = 0;
            for t in tasks {
                refused += u32::from(t.await.unwrap().is_err());
            }
            let checked = checked.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!((checked, refused), if right { (200, 0) } else { (5, 195) });
        }
    }

    #[test]
    fn a_directorys_count_is_shared_and_a_login_pages_is_not() {
        let r = Registry::default();
        let s = Settings {
            preset: None,
            paths: vec!["/login".into()],
            max_failures: 2,
            window_seconds: 60,
            ban_seconds: 60,
        };
        let on = |route: &str| {
            Guard::new(
                &s,
                r.state(Registry::route("t", route)),
                Some((r.state(Registry::directory("office")), (&s).into())),
            )
        };
        let (a, b) = (on("a"), on("b"));
        let t = Instant::now();
        let (ip, other): (IpAddr, IpAddr) =
            ("192.0.2.9".parse().unwrap(), "192.0.2.10".parse().unwrap());
        tried(&a, ip, "ali", false, t);
        tried(&b, ip, "ali", false, t);
        assert!(a.banned(ip, t).is_some() && b.banned(ip, t).is_some());
        a.posted(other, t);
        a.posted(other, t);
        assert!(a.banned(other, t).is_some() && b.banned(other, t).is_none());
        // Counted while more failures were allowed: too many for now.
        let mut loose = on("c");
        loose.passwords.as_mut().unwrap().1.max_failures = 10;
        let third: IpAddr = "192.0.2.11".parse().unwrap();
        for _ in 0..4 {
            tried(&loose, third, "ali", false, t);
        }
        assert!(matches!(
            a.reserve(client_key(third), what(&a, "ali", 0), t),
            Turn::Refused(_)
        ));
        let n = |max_failures, window, ban| Numbers {
            max_failures,
            window: Duration::from_secs(window),
            ban: Duration::from_secs(ban),
        };
        assert_eq!(n(10, 300, 9).strictest(n(3, 2, 20)), n(3, 300, 20));
    }

    #[test]
    fn a_full_table_evicts_clients_that_are_not_refused() {
        let g = guard(2);
        let t = Instant::now();
        let banned: IpAddr = "198.51.100.1".parse().unwrap();
        g.posted(banned, t);
        g.posted(banned, t);
        for i in 0..MAX_CLIENTS as u32 {
            g.posted(IpAddr::from((0x0a00_0000u32 + i).to_be_bytes()), t);
        }
        // Still counted once the table is full; the refused client stays.
        let late: IpAddr = "203.0.113.7".parse().unwrap();
        g.posted(late, t);
        g.posted(late, t);
        assert!(g.banned(late, t).is_some());
        assert!(g.banned(banned, t).is_some());
    }

    #[test]
    fn counts_outlive_a_reload_of_the_same_route() {
        let r = Registry::default();
        let s = Settings {
            preset: None,
            paths: vec!["/login".into()],
            max_failures: 2,
            window_seconds: 60,
            ban_seconds: 60,
        };
        let of = |route: &str| Guard::new(&s, r.state(Registry::route("t", route)), None);
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let t = Instant::now();
        of("r").posted(ip, t);
        of("r").posted(ip, t);
        assert!(of("r").banned(ip, t).is_some());
        assert!(of("other").banned(ip, t).is_none());
        r.retain(&["t\u{0}other".to_owned()].into_iter().collect());
        assert!(of("r").banned(ip, t).is_none());
    }
}
