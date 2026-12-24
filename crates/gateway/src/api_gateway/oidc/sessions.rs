//! What an OIDC client keeps in memory: live sessions with the tokens that
//! renew and end them, and the logins already used.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Longest refresh token kept; a session with a longer one is not renewed.
const MAX_REFRESH_TOKEN: usize = 4_096;
/// Longest ID token kept for the logout at the provider (it goes into a
/// URL); with a longer one the provider is not told whose session ends.
const MAX_ID_TOKEN_HINT: usize = 4_096;

/// What the provider gave for a session. Never logged, never sent to the
/// browser (but the ID token, in the logout's address) or the upstream.
#[derive(Default)]
pub(super) struct Tokens {
    pub refresh: Option<Box<str>>,
    pub id_token: Option<Box<str>>,
}

impl Tokens {
    pub fn new(refresh: Option<&str>, id_token: Option<&str>) -> Self {
        let kept = |t: Option<&str>, max| t.filter(|t| t.len() <= max).map(Into::into);
        Self {
            refresh: kept(refresh, MAX_REFRESH_TOKEN),
            id_token: kept(id_token, MAX_ID_TOKEN_HINT),
        }
    }
}

/// A logged-in browser.
#[derive(Clone)]
pub struct Session {
    pub subject: Arc<str>,
    pub email: Option<Arc<str>>,
    /// The groups the ID token names (`groups_claim`).
    pub groups: Arc<[String]>,
    pub(super) expires: u64,
    /// When the provider is asked whether it still stands (Unix seconds);
    /// `u64::MAX` without a refresh token.
    pub(super) check_at: u64,
    /// The login's nonce: an ID token that comes with a renewal may name
    /// no other.
    pub(super) nonce: Arc<str>,
    pub(super) tokens: Arc<Tokens>,
    /// One renewal at a time: a refresh token may be good only once.
    pub(super) gate: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("subject", &self.subject)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Live sessions, with each subject's in the order they began.
pub(super) struct Sessions {
    pub map: HashMap<[u8; 32], Session>,
    pub by_subject: HashMap<Arc<str>, VecDeque<[u8; 32]>>,
    max: usize,
    per_subject: usize,
}

impl Sessions {
    pub fn new(max: usize, per_subject: usize) -> Self {
        Self {
            map: HashMap::new(),
            by_subject: HashMap::new(),
            max,
            per_subject: per_subject.max(1),
        }
    }

    pub fn get(&self, id: &[u8; 32], now: u64) -> Option<Session> {
        self.map.get(id).filter(|s| s.expires > now).cloned()
    }

    /// Replaces a session that is still there (it may have been ended in
    /// the meantime, and then stays so).
    pub fn update(&mut self, id: &[u8; 32], s: &Session) -> bool {
        match self.map.get_mut(id) {
            Some(there) => {
                there.clone_from(s);
                true
            }
            None => false,
        }
    }

    pub fn remove(&mut self, id: &[u8; 32]) -> Option<Session> {
        let s = self.map.remove(id)?;
        if let Some(q) = self.by_subject.get_mut(&s.subject) {
            q.retain(|x| x != id);
            if q.is_empty() {
                self.by_subject.remove(&s.subject);
            }
        }
        Some(s)
    }

    /// Adds a session. The subject's expired sessions go, then, at its
    /// cap, its oldest; when the store is still full, expired sessions of
    /// everyone go. `Err`: full of live sessions of others (nobody else is
    /// logged out to make room).
    pub fn insert(&mut self, id: [u8; 32], s: Session, now: u64) -> Result<(), ()> {
        let subject = s.subject.clone();
        let own: Vec<[u8; 32]> = self
            .by_subject
            .get(&subject)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();
        for old in own {
            if self.map.get(&old).is_none_or(|x| x.expires <= now) {
                self.remove(&old);
            }
        }
        while self.by_subject.get(&subject).map_or(0, VecDeque::len) >= self.per_subject {
            let Some(oldest) = self
                .by_subject
                .get(&subject)
                .and_then(|q| q.front().copied())
            else {
                break;
            };
            self.remove(&oldest);
        }
        if self.map.len() >= self.max {
            self.map.retain(|_, x| x.expires > now);
            let map = &self.map;
            self.by_subject.retain(|_, q| {
                q.retain(|x| map.contains_key(x));
                !q.is_empty()
            });
        }
        if self.map.len() >= self.max {
            return Err(());
        }
        self.map.insert(id, s);
        self.by_subject.entry(subject).or_default().push_back(id);
        Ok(())
    }
}

/// A map with a bound and oldest-first eviction.
pub(super) struct Bounded<V> {
    pub map: HashMap<[u8; 32], V>,
    pub order: VecDeque<[u8; 32]>,
    max: usize,
}

impl<V> Bounded<V> {
    pub fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max,
        }
    }

    /// Inserts, first dropping what `expired` says is over and then the
    /// oldest entries while full.
    pub fn insert(&mut self, k: [u8; 32], v: V, expired: impl Fn(&V) -> bool) {
        if self.map.len() >= self.max {
            self.map.retain(|_, v| !expired(v));
        }
        while self.map.len() >= self.max {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        if self.order.len() > self.max.saturating_mul(2) {
            let map = &self.map;
            self.order.retain(|k| map.contains_key(k));
        }
        self.map.insert(k, v);
        self.order.push_back(k);
    }
}
