//! Sign-in against an LDAP directory (`middlewares.ldap`, ADR G0022).
//!
//! The name and password of `Authorization: Basic` are tried on the
//! directory by a simple bind, over TLS or StartTLS. What it said is
//! remembered under a digest keyed with random bytes of this process
//! (never the password): a sign-in for `cache_seconds`, a refusal for
//! [`REFUSED_FOR`], so that a page with fifty files is one question and a
//! wrong password counts once in the directory's own lockout. Equal
//! questions at the same time are asked once. When the directory cannot be
//! asked, nobody gets in (503) and nothing is remembered.
//!
//! The password always decides on the very entry whose name and groups are
//! used: where the visitor signs in with a login (`{user}@corp.example`)
//! and the entry is looked up by another attribute, the password is tried
//! on that entry too, as the two may belong to different people.

mod wire;

use super::outbound::{Outbound, SecretFile};
use crate::login_guard::{Outcome, Watch};
use crate::seldom::Seldom;
use ployrix_gateway_config::ConfigError;
use ployrix_gateway_config::ldap::{Filter, LdapDirectory, LdapUrl, MAX_USER, Part, Value};
use ployrix_gateway_config::ldap::{is_dn, user_dn_parts};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use wire::{Conn, Names, Query, Scope};

/// How long a refused name and password are refused without asking again.
pub const REFUSED_FOR: Duration = Duration::from_secs(10);
/// Sign-ins remembered per directory, and as many refusals beside them.
const MAX_CACHED: usize = 4_096;
/// Connections to one directory at a time; more sign-ins wait their turn.
const MAX_CONCURRENT: usize = 32;

/// Questions a directory has at once, those that wait for a connection
/// included. They outlive the requests they are for, so they are bounded
/// here.
const MAX_ASKING: usize = 1_024;
/// A server that could not be asked is tried after the others this long.
const DOWN_FOR: Duration = Duration::from_secs(30);
/// How long nobody is looked up after the directory refused the account
/// that does it, so that a wrong password there does not lock it out.
const ACCOUNT_PAUSE: Duration = Duration::from_secs(60);
/// The CA bundle is read again at most this often, after TLS failed.
const CA_AGAIN: Duration = Duration::from_secs(60);
/// Groups of one user.
const MAX_GROUPS: u32 = 1_000;

/// What a name is compared by: each part's attribute and value, in lower
/// case and without escapes.
type DnKey = Vec<(String, String)>;

/// A group of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The value of the first part of its name (`ops` of
    /// `cn=ops,ou=groups,…`), or the whole value when it is no such name.
    pub name: String,
    key: Option<DnKey>,
}

impl Group {
    fn new(value: &str) -> Self {
        match dn_key(value) {
            Some(key) => Self {
                name: first_value(value),
                key: Some(key),
            },
            None => Self {
                name: value.to_owned(),
                key: None,
            },
        }
    }
}

/// A group a route asks for: by its short name, or by its whole one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    Name(String),
    Entry(DnKey),
}

impl Wanted {
    pub fn new(s: &str) -> Self {
        dn_key(s).map_or_else(|| Self::Name(s.to_lowercase()), Self::Entry)
    }

    pub fn is(&self, g: &Group) -> bool {
        match self {
            Self::Name(n) => g.name.to_lowercase() == *n,
            Self::Entry(k) => g.key.as_ref() == Some(k),
        }
    }
}

/// Who signed in.
#[derive(Debug, PartialEq, Eq)]
pub struct User {
    /// As the directory writes it (`user_attribute`), whatever capitals
    /// and spaces were typed.
    pub name: String,
    pub email: Option<String>,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Known(Arc<User>),
    Refused,
    /// The directory could not be asked.
    Unavailable,
}

#[derive(Debug, Default)]
struct Counters {
    asked: u64,
    remembered: u64,
    refused: u64,
    failures: u64,
    last_error: Option<String>,
}

/// What `/api-gateway/providers` reports per directory.
#[derive(Debug, Serialize)]
pub struct LdapStatus {
    pub id: String,
    pub urls: Vec<String>,
    pub cached: usize,
    pub calls: u64,
    pub cache_hits: u64,
    pub refused: u64,
    pub failures: u64,
    pub last_error: Option<String>,
}

type Digest = [u8; 32];

/// A name and password as typed, and as the directory compares the name:
/// it does not tell upper from lower case, nor one space from two.
#[derive(Debug, Clone, Copy)]
struct Asked {
    typed: Digest,
    read: Digest,
}

/// The answer to a question, and the name and password as typed.
type Answer = Option<(Digest, Verdict)>;

/// Reads whatever a server may send (fuzzing).
#[doc(hidden)]
pub fn read_anything(message: &[u8]) {
    wire::read_anything(message);
}

/// The filter as it is sent for a visitor (fuzzing).
#[doc(hidden)]
pub fn filter_bytes(filter: &Filter, user: &str, dn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    wire::put_filter(&mut out, filter, wire::Names { user, dn });
    out
}

#[derive(Debug, Default)]
struct Remembered {
    /// By what was typed.
    known: HashMap<Digest, (Instant, Arc<User>)>,
    /// By what it reads as: another spelling is no new question.
    refused: HashMap<Digest, Instant>,
}

/// One directory.
#[derive(Debug)]
pub struct Directory {
    pub id: Box<str>,
    spec: LdapDirectory,
    servers: Vec<LdapUrl>,
    down: Mutex<Vec<Option<Instant>>>,
    outbound: Outbound,
    ca_read: Mutex<Instant>,
    account_password: SecretFile,
    account_refused: Mutex<Option<Instant>>,
    /// The parts of `user_dn`, and whether it names an entry.
    user_dn: Option<(Value, bool)>,
    user_filter: Filter,
    group_filter: Filter,
    any: Filter,
    timeout: Duration,
    key: ring::hmac::Key,
    remembered: Mutex<Remembered>,
    asking: Mutex<HashMap<Digest, watch::Receiver<Answer>>>,
    slots: tokio::sync::Semaphore,
    counters: Mutex<Counters>,
    /// What the log hears of it.
    told: Seldom,
    /// Visitors can bring these about: they are not to use up what is said
    /// of a directory that fails.
    told_refused: Seldom,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one server said.
enum Said {
    Known(User),
    Refused,
}

/// Takes the question back when it was answered or given up.
struct Asking {
    of: Arc<Directory>,
    digest: Digest,
}

impl Drop for Asking {
    fn drop(&mut self) {
        lock(&self.of.asking).remove(&self.digest);
    }
}

enum Turn {
    Ask(watch::Sender<Answer>, Asking),
    Wait(watch::Receiver<Answer>),
    /// Too many questions wait for the directory.
    Full,
}

impl Directory {
    pub fn new(d: &LdapDirectory, at: &str) -> Result<Self, ConfigError> {
        let err = |path: &str, message: String| ConfigError {
            path: format!("{at}.{path}"),
            message,
        };
        let servers = d
            .urls
            .iter()
            .map(|u| LdapUrl::parse(u))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| err("urls", e))?;
        let user_dn = d
            .user_dn
            .as_deref()
            .map(|t| user_dn_parts(t).map(|p| (p, is_dn(t))))
            .transpose()
            .map_err(|e| err("user_dn", e))?;
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut *key)
            .map_err(|_| err("id", "the system has no random bytes".into()))?;
        Ok(Self {
            id: d.id.as_str().into(),
            told: Seldom::default(),
            told_refused: Seldom::default(),
            down: Mutex::new(vec![None; servers.len()]),
            servers,
            outbound: Outbound::without_http(d.ca_bundle.as_deref())
                .map_err(|e| err("ca_bundle", e))?,
            ca_read: Mutex::new(Instant::now()),
            account_password: SecretFile::default(),
            account_refused: Mutex::default(),
            user_dn,
            user_filter: Filter::parse(&d.user_filter, false).map_err(|e| err("user_filter", e))?,
            group_filter: Filter::parse(&d.group_filter, true)
                .map_err(|e| err("group_filter", e))?,
            any: Filter::Present("objectClass".into()),
            timeout: Duration::from_millis(d.timeout_ms.into()),
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*key),
            remembered: Mutex::default(),
            asking: Mutex::default(),
            slots: tokio::sync::Semaphore::new(MAX_CONCURRENT),
            counters: Mutex::default(),
            spec: d.clone(),
        })
    }

    pub fn spec(&self) -> &LdapDirectory {
        &self.spec
    }

    pub fn tenant(&self) -> Option<&str> {
        self.spec.tenant.as_deref()
    }

    pub fn status(&self) -> LdapStatus {
        let c = lock(&self.counters);
        LdapStatus {
            id: self.id.to_string(),
            urls: self.spec.urls.clone(),
            cached: self.cached_len(),
            calls: c.asked,
            cache_hits: c.remembered,
            refused: c.refused,
            failures: c.failures,
            last_error: c.last_error.clone(),
        }
    }

    pub fn cached_len(&self) -> usize {
        let r = lock(&self.remembered);
        r.known.len() + r.refused.len()
    }

    fn digest(&self, user: &str, password: &str) -> Digest {
        let mut ctx = ring::hmac::Context::with_key(&self.key);
        ctx.update(&(user.len() as u64).to_be_bytes());
        ctx.update(user.as_bytes());
        ctx.update(password.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }

    fn recall(&self, asked: &Asked) -> Option<Verdict> {
        let now = Instant::now();
        let r = lock(&self.remembered);
        if let Some((until, u)) = r.known.get(&asked.typed)
            && *until > now
        {
            return Some(Verdict::Known(u.clone()));
        }
        r.refused
            .get(&asked.read)
            .is_some_and(|until| *until > now)
            .then_some(Verdict::Refused)
    }

    fn remember(&self, asked: Asked, v: &Verdict) {
        let now = Instant::now();
        let mut r = lock(&self.remembered);
        match v {
            Verdict::Known(u) => {
                r.refused.remove(&asked.read);
                if self.spec.cache_seconds > 0 {
                    make_room(&mut r.known, &asked.typed, |(until, _)| *until > now);
                    let until = now + Duration::from_secs(self.spec.cache_seconds.into());
                    r.known.insert(asked.typed, (until, u.clone()));
                }
            }
            Verdict::Refused => {
                r.known.remove(&asked.typed);
                make_room(&mut r.refused, &asked.read, |until| *until > now);
                r.refused.insert(asked.read, now + REFUSED_FOR);
            }
            Verdict::Unavailable => {}
        }
    }

    fn turn(self: &Arc<Self>, digest: Digest) -> Turn {
        let mut asking = lock(&self.asking);
        match asking.get(&digest) {
            Some(rx) => Turn::Wait(rx.clone()),
            None if asking.len() >= MAX_ASKING => Turn::Full,
            None => {
                let (tx, rx) = watch::channel(None);
                asking.insert(digest, rx);
                let of = self.clone();
                Turn::Ask(tx, Asking { of, digest })
            }
        }
    }

    /// Whether `password` is `user`'s. What is asked counts for `watch`'s
    /// client: `Err` when it has tried too many, for so long. A question
    /// once asked is answered and counted, whoever still waits for it.
    pub async fn check(
        self: &Arc<Self>,
        user: &str,
        password: &str,
        watch: Option<Watch<'_>>,
    ) -> Result<Verdict, Duration> {
        // No directory is asked about these: an empty password would be
        // right for every name (RFC 4513 §5.1.2).
        if password.is_empty()
            || user.trim().is_empty()
            || user.len() > MAX_USER
            || user.chars().any(char::is_control)
        {
            return Ok(Verdict::Refused);
        }
        let name = user.split_whitespace().collect::<Vec<_>>().join(" ");
        let name = name.to_lowercase();
        let mut attempt = None;
        let asked = Asked {
            typed: self.digest(user, password),
            read: self.digest(&name, password),
        };
        loop {
            if let Some(v) = self.recall(&asked) {
                lock(&self.counters).remembered += 1;
                return Ok(v);
            }
            let mut answer = match self.turn(asked.read) {
                Turn::Wait(rx) => rx,
                Turn::Full => return Ok(Verdict::Unavailable),
                Turn::Ask(tx, asking) => {
                    if let (Some(w), None) = (watch, &attempt) {
                        // Nobody else waits for this client's turn.
                        drop((tx, asking));
                        attempt = Some(w.attempt(&name, password).await?);
                        continue;
                    }
                    let rx = tx.subscribe();
                    let (of, attempt) = (self.clone(), attempt.take());
                    let user = user.to_owned();
                    let password = zeroize::Zeroizing::new(password.to_owned());
                    tokio::spawn(async move {
                        let v = of.ask(&user, &password).await;
                        of.remember(asked, &v);
                        if let Some(a) = attempt {
                            a.end(match v {
                                Verdict::Known(_) => Outcome::Right,
                                Verdict::Refused => Outcome::Wrong,
                                Verdict::Unavailable => Outcome::Unknown,
                            });
                        }
                        drop(asking);
                        let _ = tx.send(Some((asked.typed, v)));
                    });
                    rx
                }
            };
            // An error: whoever asked gave its turn back. Who another
            // spelling is, is asked for itself.
            if let Ok(v) = answer.wait_for(Option::is_some).await
                && let Some((typed, v)) = &*v
                && (*typed == asked.typed || !matches!(v, Verdict::Known(_)))
            {
                return Ok(v.clone());
            }
        }
    }

    async fn ask(&self, user: &str, password: &str) -> Verdict {
        let said = tokio::time::timeout(self.timeout, async {
            let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
            self.ask_servers(user, password).await
        })
        .await
        .unwrap_or_else(|_| Err(format!("no answer within {} ms", self.timeout.as_millis())));
        let mut c = lock(&self.counters);
        c.asked += 1;
        match said {
            Ok(Said::Known(u)) => {
                c.last_error = None;
                Verdict::Known(Arc::new(u))
            }
            Ok(Said::Refused) => {
                c.refused += 1;
                Verdict::Refused
            }
            Err(e) => {
                self.told.say(|not_logged| {
                    tracing::warn!(directory = %self.id, error = %e, not_logged, "the LDAP directory could not be asked");
                });
                c.failures += 1;
                c.last_error = Some(e);
                Verdict::Unavailable
            }
        }
    }

    /// Asks the servers one after the other until one answers; those that
    /// could not be asked lately come last.
    async fn ask_servers(&self, user: &str, password: &str) -> Result<Said, String> {
        if lock(&self.account_refused).is_some_and(|at| at.elapsed() < ACCOUNT_PAUSE) {
            return Err(
                "the directory refused bind_dn's password; trying it again in a minute".into(),
            );
        }
        let now = Instant::now();
        let mut order: Vec<usize> = (0..self.servers.len()).collect();
        {
            let down = lock(&self.down);
            order.sort_by_key(|i| down[*i].is_some_and(|until| until > now));
        }
        // One that hangs leaves time for the next.
        let share = self.timeout / u32::try_from(order.len()).unwrap_or(1).max(1);
        let mut last = String::from("no server");
        for i in order {
            let s = &self.servers[i];
            let asked = tokio::time::timeout(share, self.ask_one(s, user, password))
                .await
                .unwrap_or_else(|_| Err(format!("no answer within {} ms", share.as_millis())));
            match asked {
                Ok(said) => {
                    lock(&self.down)[i] = None;
                    return Ok(said);
                }
                Err(e) => {
                    lock(&self.down)[i] = Some(Instant::now() + DOWN_FOR);
                    last = format!("{}: {e}", s.host);
                }
            }
        }
        Err(last)
    }

    async fn ask_one(&self, s: &LdapUrl, user: &str, password: &str) -> Result<Said, String> {
        let mut c = self.connect(s).await?;
        let said = self.sign_in(&mut c, user, password).await;
        if said.is_ok() {
            c.unbind().await;
        }
        said
    }

    /// A connection ready for passwords.
    async fn connect(&self, s: &LdapUrl) -> Result<Conn, String> {
        let plain = !s.tls && !self.spec.start_tls;
        let io = self.outbound.dial(&s.host, s.port, plain).await?;
        if plain {
            return Ok(Conn::new(io));
        }
        let io = if s.tls {
            io
        } else {
            let mut c = Conn::new(io);
            c.start_tls().await?;
            c.into_inner()
        };
        match self.outbound.secure(io, &s.host).await {
            Ok(io) => Ok(Conn::new(io)),
            Err(e) => {
                let again = {
                    let mut at = lock(&self.ca_read);
                    let due = at.elapsed() >= CA_AGAIN;
                    if due {
                        *at = Instant::now();
                    }
                    due
                };
                if again {
                    self.outbound.reload_ca(&self.id).await;
                }
                Err(e)
            }
        }
    }

    async fn sign_in(&self, c: &mut Conn, user: &str, password: &str) -> Result<Said, String> {
        let d = &self.spec;
        let wanted = [&*d.user_attribute, &*d.email_attribute, &*d.group_attribute];
        let base = d.base_dn.as_deref().unwrap_or_default();
        let entry = match &self.user_dn {
            Some((parts, names_entry)) => {
                let name = fill_name(parts, user, *names_entry);
                if !passes(&c.bind(&name, password).await?)? {
                    return Ok(Said::Refused);
                }
                if *names_entry {
                    let q = Query {
                        base: &name,
                        scope: Scope::Base,
                        filter: &self.any,
                        names: Names { user, dn: "" },
                        attributes: &wanted,
                        limit: 1,
                    };
                    one(c.search(&q).await?)?.ok_or(
                        "the user signed in, but the directory does not show them their own entry",
                    )?
                } else {
                    // The login and the entry found by the filter may be
                    // two people's: the password decides on the entry too.
                    let Some(e) = self.look_up(c, base, user, &wanted).await? else {
                        return Err(format!(
                            "a user signed in, but user_filter finds no single entry of theirs below {base}"
                        ));
                    };
                    if !passes(&c.bind(&e.dn, password).await?)? {
                        self.told_refused.say(|not_logged| {
                            tracing::warn!(directory = %self.id, entry = %e.dn, not_logged, "the password is right for the login but not for the entry user_filter finds; refused");
                        });
                        return Ok(Said::Refused);
                    }
                    e
                }
            }
            None => {
                self.bind_account(c).await?;
                let Some(e) = self.look_up(c, base, user, &wanted).await? else {
                    // A name nobody has takes as long as a wrong password.
                    let nobody = format!(
                        "cn=nobody-{:016x},{base}",
                        fingerprint(&self.digest(user, ""))
                    );
                    let _ = c.bind(&nobody, password).await?;
                    return Ok(Said::Refused);
                };
                if !passes(&c.bind(&e.dn, password).await?)? {
                    return Ok(Said::Refused);
                }
                if d.group_base_dn.is_some() {
                    self.bind_account(c).await?;
                }
                e
            }
        };
        let name = user_name(&entry, &d.user_attribute)?;
        let groups = match &d.group_base_dn {
            None => entry
                .values(&d.group_attribute)
                .take(MAX_GROUPS as usize)
                .map(Group::new)
                .collect(),
            Some(base) => {
                let q = Query {
                    base,
                    scope: Scope::Subtree,
                    filter: &self.group_filter,
                    names: Names {
                        user: &name,
                        dn: &entry.dn,
                    },
                    // No attributes, only the entries' names (RFC 4511
                    // §4.5.1.8).
                    attributes: &["1.1"],
                    limit: MAX_GROUPS,
                };
                let (found, end) = c.search(&q).await?;
                match end.code {
                    wire::SUCCESS | wire::SIZE_LIMIT_EXCEEDED => {}
                    _ => return Err(format!("looking up groups failed ({end})")),
                }
                found.iter().map(|e| Group::new(&e.dn)).collect()
            }
        };
        Ok(Said::Known(User {
            email: entry
                .values(&d.email_attribute)
                .find(|m| !m.is_empty() && m.len() <= 256 && !m.chars().any(char::is_control))
                .map(str::to_owned),
            name,
            groups,
        }))
    }

    /// Signs in the account that looks users up.
    async fn bind_account(&self, c: &mut Conn) -> Result<(), String> {
        let (Some(dn), Some(file)) = (&self.spec.bind_dn, &self.spec.bind_password_file) else {
            return Ok(());
        };
        let password = self
            .account_password
            .get(file)
            .await
            .map_err(|e| format!("bind_password_file: {e}"))?;
        let o = c.bind(dn, &password).await?;
        if o.code == wire::SUCCESS {
            *lock(&self.account_refused) = None;
            return Ok(());
        }
        if o.code == wire::INVALID_CREDENTIALS {
            *lock(&self.account_refused) = Some(Instant::now());
        }
        Err(format!("the directory refused bind_dn ({o})"))
    }

    /// The one entry of `user`, if there is exactly one.
    async fn look_up(
        &self,
        c: &mut Conn,
        base: &str,
        user: &str,
        wanted: &[&str],
    ) -> Result<Option<wire::Entry>, String> {
        let q = Query {
            base,
            scope: Scope::Subtree,
            filter: &self.user_filter,
            names: Names { user, dn: "" },
            attributes: wanted,
            limit: 2,
        };
        let (found, end) = c.search(&q).await?;
        if found.len() > 1 || end.code == wire::SIZE_LIMIT_EXCEEDED {
            self.told_refused.say(|not_logged| {
                tracing::warn!(directory = %self.id, not_logged, "user_filter matches more than one entry; refused");
            });
            return Ok(None);
        }
        one((found, end))
    }
}

/// The entry of a search that asked for one.
fn one((mut found, end): (Vec<wire::Entry>, wire::Outcome)) -> Result<Option<wire::Entry>, String> {
    match end.code {
        wire::SUCCESS | wire::NO_SUCH_OBJECT if found.len() <= 1 => {
            // Nobody's name is empty: a bind with one says nothing.
            Ok(found.pop().filter(|e| !e.dn.is_empty()))
        }
        _ => Err(format!("looking up the user failed ({end})")),
    }
}

/// Whether a user's bind passed. What says something about the user (a
/// wrong password, a locked or disabled account) is a refusal; the rest
/// says something about the directory and is an error.
fn passes(o: &wire::Outcome) -> Result<bool, String> {
    match o.code {
        wire::SUCCESS => Ok(true),
        // constraintViolation (too many tries), noSuchObject,
        // invalidDNSyntax, inappropriateAuthentication,
        // invalidCredentials, insufficientAccessRights,
        // unwillingToPerform (the account is disabled)
        19 | 32 | 34 | 48 | 49 | 50 | 53 => {
            if o.code != wire::INVALID_CREDENTIALS {
                tracing::debug!(answer = %o, "the LDAP directory refused a sign-in");
            }
            Ok(false)
        }
        _ => Err(format!("signing in failed ({o})")),
    }
}

/// The user's name: `attribute`'s value. Among several the one the entry is
/// named by, else the first in order: one person is one name to the
/// application, quotas and rules, however they typed it.
fn user_name(e: &wire::Entry, attribute: &str) -> Result<String, String> {
    let dn = dn_key(&e.dn).and_then(|k| k.into_iter().next());
    let naming = dn.filter(|(a, _)| a.eq_ignore_ascii_case(attribute));
    let plain = |v: &str| {
        let v = v.to_lowercase();
        v.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    e.values(attribute)
        .find(|v| naming.as_ref().is_some_and(|(_, n)| *n == plain(v)))
        .or_else(|| e.values(attribute).min())
        .filter(|n| !n.is_empty() && n.len() <= MAX_USER && !n.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or_else(|| format!("the user's entry has no usable '{attribute}' (user_attribute)"))
}

/// `user_dn` with the typed name in it, escaped where it is part of an
/// entry's name (RFC 4514 §2.4).
fn fill_name(parts: &Value, user: &str, escaped: bool) -> String {
    let mut out = String::new();
    for p in parts {
        match p {
            Part::Text(t) => out.push_str(&String::from_utf8_lossy(t)),
            Part::User if escaped => escape_dn(&mut out, user),
            Part::User => out.push_str(user),
            Part::Dn => {}
        }
    }
    out
}

fn escape_dn(out: &mut String, s: &str) {
    let last = s.chars().count().saturating_sub(1);
    for (i, c) in s.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
            || (c == '#' && i == 0)
            || (c == ' ' && (i == 0 || i == last));
        if special {
            out.push('\\');
        }
        out.push(c);
    }
}

/// The parts of a distinguished name, or `None` when `s` is none.
fn dn_key(s: &str) -> Option<DnKey> {
    split_dn(s)
        .into_iter()
        .map(|p| {
            let (a, v) = p.split_once('=')?;
            let a = a.trim();
            let named = !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
            named.then(|| {
                let v = unescape(v.trim()).to_lowercase();
                // Runs of spaces are one (RFC 4518 §2.6.1).
                let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
                (a.to_ascii_lowercase(), v)
            })
        })
        .collect()
}

/// The value of a name's first part, readable.
fn first_value(dn: &str) -> String {
    split_dn(dn)
        .first()
        .and_then(|p| p.split_once('='))
        .map(|(_, v)| unescape(v.trim()).replace(PLUS, "+"))
        .unwrap_or_else(|| dn.to_owned())
}

/// Stands for a `+` that joins two values, which an escaped one does not.
const PLUS: char = '\u{1}';

fn split_dn(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut from, mut escaped) = (0, false);
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out
}

fn unescape(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |at: usize| {
            b.get(at..at + 2)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        };
        match b[i] {
            b'\\' => match (hex(i + 1), b.get(i + 1)) {
                (Some(x), _) => {
                    out.push(x);
                    i += 3;
                }
                (None, Some(c)) => {
                    out.push(*c);
                    i += 2;
                }
                (None, None) => i += 1,
            },
            b'+' => {
                out.push(PLUS as u8);
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn fingerprint(d: &Digest) -> u64 {
    d.iter().take(8).fold(0, |n, b| (n << 8) | u64::from(*b))
}

/// Room for `digest`: what ran out goes first, then any one (what is
/// remembered is only a shortcut).
fn make_room<V>(m: &mut HashMap<Digest, V>, digest: &Digest, live: impl Fn(&V) -> bool) {
    if m.len() < MAX_CACHED || m.contains_key(digest) {
        return;
    }
    m.retain(|_, v| live(v));
    if m.len() >= MAX_CACHED
        && let Some(k) = m.keys().next().copied()
    {
        m.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_name_stays_one_value_of_the_entry_name() {
        let parts = user_dn_parts("uid={user},dc=x").expect("parts");
        for (typed, want) in [
            ("ali", "uid=ali,dc=x"),
            ("a,dc=y", "uid=a\\,dc\\=y,dc=x"),
            (" a ", "uid=\\ a\\ ,dc=x"),
            ("#1+2", "uid=\\#1\\+2,dc=x"),
            ("a\\", "uid=a\\\\,dc=x"),
            ("çağ", "uid=çağ,dc=x"),
        ] {
            let got = fill_name(&parts, typed, true);
            assert_eq!(got, want);
            let key = dn_key(&got).expect("a name");
            assert_eq!(key.len(), 2, "{got}");
        }
        let login = user_dn_parts("{user}@corp.test").expect("parts");
        assert_eq!(fill_name(&login, "a.b", false), "a.b@corp.test");
    }

    #[test]
    fn groups_are_compared_by_short_or_whole_name() {
        let g = Group::new("CN=Ops Team,OU=Groups,DC=corp,DC=test");
        assert_eq!(g.name, "Ops Team");
        assert!(Wanted::new("ops team").is(&g));
        assert!(Wanted::new("cn=ops  team, ou=groups, dc=corp, dc=test").is(&g));
        assert!(!Wanted::new("cn=ops team,ou=other,dc=corp,dc=test").is(&g));
        assert!(!Wanted::new("ops").is(&g));
        // Escapes are ways to write the same name, not other names.
        let odd = Group::new("cn=a\\2cb\\+c,dc=x");
        assert_eq!(odd.name, "a,b+c");
        assert!(Wanted::new("cn=a\\,b\\2bc,dc=x").is(&odd));
        // A joined pair is not the value that looks like it.
        assert!(!Wanted::new("cn=a\\,b+c,dc=x").is(&odd));
        let plain = Group::new("ops");
        assert!(Wanted::new("OPS").is(&plain) && !Wanted::new("cn=ops,dc=x").is(&plain));
    }

    #[test]
    fn a_name_comes_from_the_entry() {
        for (dn, named) in [
            ("uid=a.y,ou=people,dc=x", "a.y"),
            ("UID=ALI,ou=people,dc=x", "Ali"),
            ("uid=a.y+cn=Ali,dc=x", "Ali"),
            ("cn=a.y,dc=x", "Ali"),
            ("uid=gone,dc=x", "Ali"),
            ("x", "Ali"),
        ] {
            let e = wire::Entry {
                dn: dn.into(),
                attributes: vec![("uid".into(), vec![b"a.y".to_vec(), b"Ali".to_vec()])],
            };
            assert_eq!(user_name(&e, "UID").as_deref(), Ok(named), "{dn}");
            assert!(user_name(&e, "cn").is_err());
        }
    }
}
