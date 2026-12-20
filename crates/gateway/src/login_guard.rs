//! Brute-force protection for login endpoints.
//!
//! A route's guard counts login attempts per client (IPv4 address, IPv6
//! /64): every `POST` to a counted path, and every basic-auth request with
//! wrong credentials. The application's answer is not used to tell a good
//! login from a bad one: WordPress redirects for other things than a good
//! login (`?action=postpass`), Laravel redirects after a failed one. After
//! `max_failures` attempts within `window_seconds` the client is refused
//! with 429 on those paths (and on basic auth, before any bcrypt work) for
//! `ban_seconds`; the rest of the site stays reachable. Right basic-auth
//! credentials clear the count (only the password gives them). Counts
//! survive configuration reloads (they belong to the tenant and route),
//! and the table is bounded: when full, expired entries are swept (at most
//! once a second), else a client that is not refused makes room.

use crate::limits::client_key;
use ployrix_gateway_config::LoginGuard as Settings;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Clients tracked per route.
const MAX_CLIENTS: usize = 100_000;

/// A full table is swept at most this often.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    since: Instant,
    banned_until: Option<Instant>,
}

/// The counts of one route, kept across reloads.
#[derive(Debug, Default)]
pub struct State {
    clients: Mutex<Clients>,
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
    max_failures: u32,
    window: Duration,
    ban: Duration,
    state: Arc<State>,
}

impl Guard {
    pub fn new(s: &Settings, state: Arc<State>) -> Self {
        let mut paths: Vec<Box<str>> = s.paths.iter().map(|p| p.as_str().into()).collect();
        let mut closed: Vec<Box<str>> = Vec::new();
        if let Some(p) = s.preset {
            paths.extend(p.paths().iter().map(|p| (*p).into()));
            closed.extend(p.closed_paths().iter().map(|p| (*p).into()));
        }
        Self {
            paths: paths.into(),
            closed: closed.into(),
            max_failures: s.max_failures,
            window: Duration::from_secs(u64::from(s.window_seconds)),
            ban: Duration::from_secs(u64::from(s.ban_seconds)),
            state,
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
        let clients = self.state.clients.lock().ok()?;
        let until = clients.map.get(&client_key(ip))?.banned_until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Records an attempt: `success` (right basic-auth credentials) clears
    /// the client's count, anything else adds to it.
    pub fn record(&self, ip: IpAddr, success: bool, now: Instant) {
        let key = client_key(ip);
        let Ok(mut guard) = self.state.clients.lock() else {
            return;
        };
        let clients = &mut *guard;
        if success {
            clients.map.remove(&key);
            return;
        }
        if !clients.map.contains_key(&key) && clients.map.len() >= MAX_CLIENTS {
            if clients
                .swept
                .is_none_or(|t| now.duration_since(t) >= SWEEP_EVERY)
            {
                clients.swept = Some(now);
                let window = self.window;
                clients.map.retain(|_, e| match e.banned_until {
                    Some(u) => u > now,
                    None => now.duration_since(e.since) < window,
                });
            }
            if clients.map.len() >= MAX_CLIENTS {
                // Room for the newcomer: a client that is not refused goes
                // (a refused one stays refused).
                let victim = clients
                    .map
                    .iter()
                    .find(|(_, e)| e.banned_until.is_none())
                    .map(|(k, _)| *k);
                let Some(victim) = victim else {
                    tracing::warn!(
                        "login guard table full of refused clients ({MAX_CLIENTS}); not counted"
                    );
                    return;
                };
                clients.map.remove(&victim);
            }
        }
        let e = clients.map.entry(key).or_insert(Entry {
            failures: 0,
            since: now,
            banned_until: None,
        });
        if e.banned_until.is_some_and(|u| u <= now) || now.duration_since(e.since) >= self.window {
            *e = Entry {
                failures: 0,
                since: now,
                banned_until: None,
            };
        }
        e.failures = e.failures.saturating_add(1);
        if e.failures >= self.max_failures && e.banned_until.is_none() {
            e.banned_until = Some(now + self.ban);
            tracing::warn!(client = %key, failures = e.failures, "login guard: client refused");
        }
    }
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

/// Lasting guard counts by tenant and route.
#[derive(Debug, Default)]
pub struct Registry {
    states: Mutex<HashMap<String, Arc<State>>>,
}

impl Registry {
    /// The counts of a route, made on first use.
    pub fn state(&self, tenant: &str, route: &str) -> Arc<State> {
        let key = format!("{tenant}\u{0}{route}");
        match self.states.lock() {
            Ok(mut m) => m.entry(key).or_default().clone(),
            Err(_) => Arc::default(),
        }
    }

    /// Routes with counts kept now.
    pub fn routes(&self) -> usize {
        self.states.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Forgets routes that are gone (`keep`: `tenant\0route` keys in use).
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
        )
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
    fn failures_ban_successes_clear_and_bans_expire() {
        let g = guard(3);
        let t = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "2001:db8::1".parse().unwrap();
        g.record(a, false, t);
        g.record(a, false, t);
        g.record(a, true, t);
        g.record(a, false, t);
        g.record(a, false, t);
        assert_eq!(g.banned(a, t), None, "right credentials cleared the count");
        g.record(a, false, t);
        assert_eq!(g.banned(a, t), Some(Duration::from_secs(120)));
        assert_eq!(g.banned(a, t + Duration::from_secs(120)), None);
        // Another address of the same /64 shares the count.
        for _ in 0..3 {
            g.record(b, false, t);
        }
        assert!(g.banned("2001:db8::2".parse().unwrap(), t).is_some());
        // Failures spread beyond the window do not add up.
        let c: IpAddr = "192.0.2.3".parse().unwrap();
        for i in 0..5u64 {
            g.record(c, false, t + Duration::from_secs(61 * i));
        }
        assert_eq!(g.banned(c, t + Duration::from_secs(300)), None);
    }

    #[test]
    fn a_full_table_evicts_clients_that_are_not_refused() {
        let g = guard(2);
        let t = Instant::now();
        let banned: IpAddr = "198.51.100.1".parse().unwrap();
        g.record(banned, false, t);
        g.record(banned, false, t);
        for i in 0..MAX_CLIENTS as u32 {
            g.record(IpAddr::from((0x0a00_0000u32 + i).to_be_bytes()), false, t);
        }
        // Still counted once the table is full; the refused client stays.
        let late: IpAddr = "203.0.113.7".parse().unwrap();
        g.record(late, false, t);
        g.record(late, false, t);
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
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let t = Instant::now();
        Guard::new(&s, r.state("t", "r")).record(ip, false, t);
        Guard::new(&s, r.state("t", "r")).record(ip, false, t);
        assert!(Guard::new(&s, r.state("t", "r")).banned(ip, t).is_some());
        assert!(
            Guard::new(&s, r.state("t", "other"))
                .banned(ip, t)
                .is_none()
        );
        r.retain(&["t\u{0}other".to_owned()].into_iter().collect());
        assert!(Guard::new(&s, r.state("t", "r")).banned(ip, t).is_none());
    }
}
