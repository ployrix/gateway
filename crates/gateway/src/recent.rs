//! Requests as they are answered, for whoever is looking right now
//! (`POST /requests` of the admin API; the panel's Requests page and
//! `traffic requests` in the terminal ask it every two seconds).
//!
//! Nothing is kept while nobody looks: a request then costs one atomic
//! load. A question opens a watch for its filter, which ends [`WATCH`]
//! after the last question, and everything it kept is dropped with it.
//! Between two questions at most [`KEPT`] requests are kept; the rest are
//! only counted, so watching a busy gateway stays cheap and the reader is
//! told how many it did not see.
//!
//! What is kept is what the access log says of a request, plus why the
//! gateway refused it. Never the query string, a header, a cookie or a
//! body: they can hold secrets.

use crate::endpoint::EndpointAddr;
use arc_swap::ArcSwap;
use http::{Method, StatusCode, Version};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long a watch lives without a question.
pub const WATCH: Duration = Duration::from_secs(15);
/// Most requests a watch keeps, and most it takes between two questions.
pub const KEPT: usize = 500;
/// Most filters watched at the same time.
pub const MAX_WATCHES: usize = 8;
/// A watch nobody asked for this long gives its place to a new one when
/// all are taken: readers ask every two seconds.
const LEFT: Duration = Duration::from_secs(5);
/// Longest path shown; longer ones are cut.
const MAX_PATH: usize = 512;
/// Longest value of a filter field.
const MAX_VALUE: usize = 255;

/// Which requests to show; an empty filter shows all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filter {
    /// A route's id.
    pub route: Option<String>,
    /// Only requests no route matched.
    pub unmatched: bool,
    /// Part of the host name.
    pub host: Option<String>,
    /// Part of the path.
    pub path: Option<String>,
    pub method: Option<String>,
    /// An address or a network (`203.0.113.0/24`).
    pub client: Option<String>,
    /// A status (`404`) or a class of them (`5xx`).
    pub status: Option<String>,
    /// Only answers that took at least this long to begin.
    pub min_ms: Option<u32>,
    /// Only what the gateway itself refused or could not deliver.
    pub refused: bool,
}

/// `POST /requests`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Question {
    /// `last` of the previous answer; without it everything kept.
    pub after: Option<u64>,
    pub filter: Filter,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    /// To send as `after` with the next question.
    pub last: u64,
    /// The question opened the watch: nothing was kept before it.
    pub started: bool,
    /// Requests that matched since `after` and are not listed.
    pub missed: u64,
    /// Seconds until the watch ends without another question.
    pub watch_seconds: u64,
    #[serde(serialize_with = "list")]
    pub requests: Vec<Arc<Seen>>,
}

/// One request, as shown.
#[derive(Debug, Serialize)]
pub struct Seen {
    pub seq: u64,
    /// When it arrived, in milliseconds since 1970.
    pub at_ms: u64,
    /// From its arrival until its answer began.
    pub ms: f64,
    pub client: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub version: &'static str,
    pub tls: bool,
    #[serde(serialize_with = "text")]
    pub listener: Arc<str>,
    pub status: u16,
    /// Why the gateway answered itself; absent for an application's answer
    /// and for what a route is there to do (a redirect, a file).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "maybe")]
    pub route: Option<Arc<str>>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "maybe")]
    pub upstream: Option<Arc<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// What the cache did (`HIT`, `MISS`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<String>,
    /// The API consumer the request was from.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "maybe")]
    pub consumer: Option<Arc<str>>,
    /// The id on the gateway's own error page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

// Shared text without serde's `rc` feature, which would let documents be
// read into shared values as well.
fn text<S: serde::Serializer>(v: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v)
}

fn maybe<S: serde::Serializer>(v: &Option<Arc<str>>, s: S) -> Result<S::Ok, S::Error> {
    v.as_deref().serialize(s)
}

fn list<S: serde::Serializer>(v: &[Arc<Seen>], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(v.iter().map(|x| &**x))
}

/// An answered request, borrowed: nothing is copied before a watch wants
/// it.
#[derive(Debug)]
pub(crate) struct Answered<'a> {
    pub(crate) started: Instant,
    pub(crate) elapsed: Duration,
    pub(crate) client: IpAddr,
    pub(crate) method: &'a Method,
    pub(crate) ask: &'a crate::error_page::Ask,
    pub(crate) path: &'a str,
    pub(crate) version: Version,
    pub(crate) tls: bool,
    pub(crate) listener: &'a Arc<str>,
    pub(crate) status: StatusCode,
    pub(crate) why: Option<&'static str>,
    pub(crate) route: Option<&'a Arc<str>>,
    pub(crate) upstream: Option<&'a Arc<str>>,
    pub(crate) target: Option<&'a EndpointAddr>,
    pub(crate) cache: Option<&'a str>,
    pub(crate) consumer: Option<Arc<str>>,
    pub(crate) request_id: Option<&'a str>,
}

impl Answered<'_> {
    fn host(&self) -> String {
        self.ask.host().unwrap_or_default()
    }

    fn seen(&self, seq: u64) -> Seen {
        // (Back from now: `wall_time_for` knows only a request that has just
        // arrived, and this one may have taken a while.)
        let at = std::time::SystemTime::now()
            .checked_sub(self.started.elapsed())
            .unwrap_or(std::time::UNIX_EPOCH)
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Seen {
            seq,
            at_ms: at,
            ms: (self.elapsed.as_secs_f64() * 1e6).round() / 1e3,
            client: self.client,
            method: cut(self.method.as_str(), 32),
            host: self.host(),
            path: cut(self.path, MAX_PATH),
            version: match self.version {
                Version::HTTP_09 => "HTTP/0.9",
                Version::HTTP_10 => "HTTP/1.0",
                Version::HTTP_2 => "HTTP/2",
                Version::HTTP_3 => "HTTP/3",
                _ => "HTTP/1.1",
            },
            tls: self.tls,
            listener: self.listener.clone(),
            status: self.status.as_u16(),
            why: self.why,
            route: self.route.cloned(),
            upstream: self.upstream.cloned(),
            target: self.target.map(ToString::to_string),
            cache: self.cache.map(|c| cut(c, 16)),
            consumer: self.consumer.clone(),
            request_id: self.request_id.map(str::to_owned),
        }
    }
}

/// `s`, or its beginning when it is longer than `most` bytes.
fn cut(s: &str, most: usize) -> String {
    if s.len() <= most {
        return s.to_owned();
    }
    let mut end = most;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// A filter's status: one, or a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wanted {
    One(u16),
    Class(u16),
}

/// A checked [`Filter`].
#[derive(Debug)]
struct Checked {
    route: Option<Box<str>>,
    unmatched: bool,
    host: Option<Box<str>>,
    path: Option<Box<str>>,
    method: Option<Box<str>>,
    client: Option<crate::net::Networks>,
    status: Option<Wanted>,
    min: Duration,
    refused: bool,
}

impl Checked {
    fn of(f: &Filter) -> Result<Self, String> {
        let text = |name: &str, v: &Option<String>| -> Result<Option<Box<str>>, String> {
            match v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                None => Ok(None),
                Some(v) if v.len() > MAX_VALUE || v.chars().any(char::is_control) => {
                    Err(format!("{name}: at most {MAX_VALUE} characters"))
                }
                Some(v) => Ok(Some(v.into())),
            }
        };
        let route = text("route", &f.route)?;
        if route.is_some() && f.unmatched {
            return Err("route and unmatched exclude each other".into());
        }
        Ok(Self {
            route,
            unmatched: f.unmatched,
            host: text("host", &f.host)?.map(|h| h.to_ascii_lowercase().into()),
            path: text("path", &f.path)?,
            method: text("method", &f.method)?,
            client: text("client", &f.client)?
                .map(|c| {
                    crate::net::Networks::parse(&[c])
                        .map_err(|_| "client: an address or a network (203.0.113.0/24)".to_owned())
                })
                .transpose()?,
            status: text("status", &f.status)?
                .map(|s| wanted(&s).ok_or("status: a status (404) or a class of them (5xx)"))
                .transpose()?,
            min: Duration::from_millis(f.min_ms.unwrap_or(0).into()),
            refused: f.refused,
        })
    }

    fn wants(&self, r: &Answered<'_>) -> bool {
        (!self.refused || r.why.is_some())
            && r.elapsed >= self.min
            && self.status.is_none_or(|w| match w {
                Wanted::One(s) => s == r.status.as_u16(),
                Wanted::Class(c) => c == r.status.as_u16() / 100,
            })
            && (!self.unmatched || r.route.is_none())
            && self
                .route
                .as_deref()
                .is_none_or(|w| r.route.is_some_and(|id| **id == *w))
            && self
                .method
                .as_deref()
                .is_none_or(|m| r.method.as_str().eq_ignore_ascii_case(m))
            && self.client.as_ref().is_none_or(|n| n.contains(r.client))
            && self.path.as_deref().is_none_or(|p| r.path.contains(p))
            && self.host.as_deref().is_none_or(|h| r.host().contains(h))
    }
}

fn wanted(s: &str) -> Option<Wanted> {
    let b = s.as_bytes();
    if b.len() != 3 || !(b'1'..=b'5').contains(&b[0]) {
        return None;
    }
    if b[1..].eq_ignore_ascii_case(b"xx") {
        return Some(Wanted::Class(u16::from(b[0] - b'0')));
    }
    // Digits only: `parse` alone would take a sign.
    (b.iter().all(u8::is_ascii_digit))
        .then(|| s.parse().ok().map(Wanted::One))
        .flatten()
}

/// What a watch holds.
#[derive(Debug)]
struct Ring {
    /// Counts every request that matched, listed or not.
    last: u64,
    /// `last` when the watch opened.
    first: u64,
    /// Requests kept since the last question.
    fresh: usize,
    asked: Instant,
    kept: VecDeque<Arc<Seen>>,
}

#[derive(Debug)]
struct Watch {
    filter: Filter,
    checked: Checked,
    ring: Mutex<Ring>,
}

impl Watch {
    fn ring(&self) -> MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn note(&self, r: &Answered<'_>) {
        if !self.checked.wants(r) {
            return;
        }
        let mut ring = self.ring();
        ring.last += 1;
        if ring.fresh >= KEPT {
            return;
        }
        ring.fresh += 1;
        let seen = Arc::new(r.seen(ring.last));
        if ring.kept.len() >= KEPT {
            ring.kept.pop_front();
        }
        ring.kept.push_back(seen);
    }

    fn read(&self, after: Option<u64>, started: bool, now: Instant) -> Answer {
        let mut ring = self.ring();
        ring.asked = now;
        ring.fresh = 0;
        // A number from an earlier watch is older than all of this one's.
        let from = after.unwrap_or(0).clamp(ring.first, ring.last);
        let requests: Vec<Arc<Seen>> = ring.kept.iter().filter(|s| s.seq > from).cloned().collect();
        let missed = match after {
            Some(_) => (ring.last - from).saturating_sub(requests.len() as u64),
            None => 0,
        };
        Answer {
            last: ring.last,
            started,
            missed,
            watch_seconds: WATCH.as_secs(),
            requests,
        }
    }
}

/// The watches of a gateway; the same object in every snapshot.
#[derive(Debug)]
pub struct Recent {
    born: Instant,
    /// Until when somebody looks, in milliseconds since `born`; 0: nobody.
    until_ms: AtomicU64,
    watches: ArcSwap<Vec<Arc<Watch>>>,
    /// Held while the list of watches changes.
    edit: Mutex<()>,
}

impl Default for Recent {
    fn default() -> Self {
        Self {
            born: Instant::now(),
            until_ms: AtomicU64::new(0),
            watches: ArcSwap::default(),
            edit: Mutex::new(()),
        }
    }
}

impl Recent {
    /// Whether anybody is looking: all a request pays otherwise.
    #[inline]
    pub(crate) fn watched(&self, now: Instant) -> bool {
        let until = self.until_ms.load(Ordering::Relaxed);
        until != 0 && self.ms(now) < until
    }

    fn ms(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.born).as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn note(&self, r: &Answered<'_>) {
        for w in self.watches.load().iter() {
            w.note(r);
        }
    }

    /// Answers a question and keeps its watch open. The error says what is
    /// wrong with the question, or that all places are taken.
    pub fn look(self: &Arc<Self>, q: &Question) -> Result<Answer, LookError> {
        let (answer, opened) = self.look_at(q, Instant::now())?;
        if opened {
            let all = self.clone();
            // Ends with the last watch: what was kept does not outlive the
            // looking, whether or not another request comes.
            tokio::spawn(async move {
                while all.sweep(Instant::now()) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        }
        Ok(answer)
    }

    /// The answer, and whether it opened the first watch.
    fn look_at(&self, q: &Question, now: Instant) -> Result<(Answer, bool), LookError> {
        let edit = self.edit.lock().unwrap_or_else(|e| e.into_inner());
        let mut watches: Vec<Arc<Watch>> = self.live(now);
        let none = watches.is_empty();
        let known = watches.iter().find(|w| w.filter == q.filter).cloned();
        let started = known.is_none();
        let watch = match known {
            Some(w) => w,
            None => {
                let checked = Checked::of(&q.filter).map_err(LookError::Question)?;
                if watches.len() >= MAX_WATCHES {
                    let (i, asked) = watches
                        .iter()
                        .enumerate()
                        .map(|(i, w)| (i, w.ring().asked))
                        .min_by_key(|(_, asked)| *asked)
                        .ok_or(LookError::Full)?;
                    if now.saturating_duration_since(asked) < LEFT {
                        return Err(LookError::Full);
                    }
                    watches.swap_remove(i);
                }
                // Counting from the clock: a number of an earlier watch, or
                // of the gateway before a restart, is never ahead.
                let first = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(0));
                let w = Arc::new(Watch {
                    filter: q.filter.clone(),
                    checked,
                    ring: Mutex::new(Ring {
                        last: first,
                        first,
                        fresh: 0,
                        asked: now,
                        kept: VecDeque::new(),
                    }),
                });
                watches.push(w.clone());
                w
            }
        };
        let answer = watch.read(q.after, started, now);
        if started {
            self.watches.store(Arc::new(watches));
        }
        self.until_ms
            .store(self.ms(now + WATCH).max(1), Ordering::Relaxed);
        drop(edit);
        Ok((answer, none))
    }

    /// The watches somebody asked within [`WATCH`].
    fn live(&self, now: Instant) -> Vec<Arc<Watch>> {
        self.watches
            .load()
            .iter()
            .filter(|w| now.saturating_duration_since(w.ring().asked) < WATCH)
            .cloned()
            .collect()
    }

    /// Drops the watches nobody asks any more; `false` when none is left.
    fn sweep(&self, now: Instant) -> bool {
        let _edit = self.edit.lock().unwrap_or_else(|e| e.into_inner());
        let live = self.live(now);
        let some = !live.is_empty();
        if live.len() != self.watches.load().len() {
            self.watches.store(Arc::new(live));
        }
        if !some {
            self.until_ms.store(0, Ordering::Relaxed);
        }
        some
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookError {
    /// The question makes no sense.
    Question(String),
    /// [`MAX_WATCHES`] filters are watched already.
    Full,
}

impl std::fmt::Display for LookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Question(e) => f.write_str(e),
            Self::Full => write!(
                f,
                "{MAX_WATCHES} different filters are being watched already; try again when one of them is closed"
            ),
        }
    }
}

/// Why the gateway answered a request itself, on an answer that is not one
/// of its marked errors (those carry it in their mark).
#[derive(Debug, Clone, Copy)]
struct Why(&'static str);

/// Notes on `resp` why the gateway gave it; the first reason stays.
pub(crate) fn because<B>(mut resp: http::Response<B>, why: &'static str) -> http::Response<B> {
    let ext = resp.extensions_mut();
    if let Some(mark) = ext.get_mut::<crate::error_page::GatewayError>() {
        mark.why.get_or_insert(why);
    } else if ext.get::<Why>().is_none() {
        ext.insert(Why(why));
    }
    resp
}

/// The reason [`because`] noted.
pub(crate) fn why<B>(resp: &http::Response<B>) -> Option<&'static str> {
    let ext = resp.extensions();
    ext.get::<crate::error_page::GatewayError>()
        .and_then(|m| m.why)
        .or_else(|| ext.get::<Why>().map(|w| w.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Req {
        host: &'static str,
        path: &'static str,
        status: u16,
        route: Option<Arc<str>>,
        client: &'static str,
        ms: u64,
        /// Seconds since it arrived.
        ago: u64,
        why: Option<&'static str>,
    }

    const REQ: Req = Req {
        host: "shop.example.com",
        path: "/cart",
        status: 200,
        route: None,
        client: "203.0.113.7",
        ms: 5,
        ago: 0,
        why: None,
    };

    impl Req {
        fn with<T>(&self, f: impl FnOnce(&Answered<'_>) -> T) -> T {
            let ask = crate::error_page::Ask {
                host: Some(http::HeaderValue::from_static(self.host)),
                ..Default::default()
            };
            let started = Instant::now().checked_sub(Duration::from_secs(self.ago));
            f(&Answered {
                started: started.expect("a clock that ran before"),
                elapsed: Duration::from_millis(self.ms),
                client: self.client.parse().expect("ip"),
                method: &Method::GET,
                ask: &ask,
                path: self.path,
                version: Version::HTTP_11,
                tls: false,
                listener: &"web".into(),
                status: StatusCode::from_u16(self.status).expect("status"),
                why: self.why,
                route: self.route.as_ref(),
                upstream: None,
                target: None,
                cache: None,
                consumer: None,
                request_id: None,
            })
        }
    }

    fn all() -> Question {
        Question::default()
    }

    fn after(last: u64) -> Question {
        Question {
            after: Some(last),
            ..Question::default()
        }
    }

    fn only(filter: serde_json::Value) -> Question {
        serde_json::from_value(serde_json::json!({"filter": filter})).expect("a question")
    }

    /// Not the time at which it was answered.
    #[test]
    fn a_slow_request_has_the_time_at_which_it_arrived() {
        let slow = Req {
            ago: 30,
            ms: 30_000,
            ..REQ
        };
        let shown = slow.with(|a| a.seen(1).at_ms);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970");
        let ago = now.as_secs_f64() - shown as f64 / 1e3;
        assert!((29.9..35.0).contains(&ago), "{ago} seconds ago");
    }

    #[test]
    fn nothing_is_kept_unless_somebody_looks() {
        let r = Recent::default();
        let t = Instant::now();
        assert!(!r.watched(t));
        REQ.with(|a| r.note(a));
        let (first, opened) = r.look_at(&all(), t).expect("answer");
        assert!(opened && first.started && first.requests.is_empty());
        assert!(r.watched(t));
        REQ.with(|a| r.note(a));
        let (second, opened) = r.look_at(&after(first.last), t).expect("answer");
        assert!(!opened && !second.started);
        assert_eq!((second.requests.len(), second.missed), (1, 0));
        let s = &second.requests[0];
        assert_eq!((s.host.as_str(), s.path.as_str()), (REQ.host, REQ.path));
        assert_eq!((s.ms, s.status, s.version), (5.0, 200, "HTTP/1.1"));
        // Asked again from there, nothing twice.
        let (third, _) = r.look_at(&after(second.last), t).expect("answer");
        assert!(third.requests.is_empty() && third.missed == 0);
    }

    #[test]
    fn a_watch_ends_and_takes_what_it_kept_with_it() {
        let r = Recent::default();
        let t = Instant::now();
        r.look_at(&all(), t).expect("answer");
        REQ.with(|a| r.note(a));
        assert!(r.sweep(t + WATCH - Duration::from_millis(1)));
        assert!(!r.watched(t + WATCH));
        assert!(!r.sweep(t + WATCH));
        assert!(r.watches.load().is_empty());
        // The next watch knows nothing of it, and a number of the old one
        // is not taken for one of its own.
        let (a, _) = r.look_at(&after(1), t + WATCH * 2).expect("answer");
        assert!(a.started && a.requests.is_empty() && a.missed == 0);
    }

    #[test]
    fn a_busy_gateway_is_counted_not_kept() {
        let r = Recent::default();
        let t = Instant::now();
        let (a, _) = r.look_at(&all(), t).expect("answer");
        for _ in 0..KEPT + 40 {
            REQ.with(|x| r.note(x));
        }
        let (b, _) = r.look_at(&after(a.last), t).expect("answer");
        assert_eq!((b.requests.len(), b.missed), (KEPT, 40));
        // A question makes room again.
        REQ.with(|x| r.note(x));
        let (c, _) = r.look_at(&after(b.last), t).expect("answer");
        assert_eq!((c.requests.len(), c.missed), (1, 0));
        assert!(r.watches.load()[0].ring().kept.len() <= KEPT);
    }

    #[test]
    fn filters_choose() {
        let route: Arc<str> = "shop".into();
        let hit = |f: serde_json::Value, r: &Req| {
            let c = Checked::of(&only(f).filter).expect("a filter");
            r.with(|a| c.wants(a))
        };
        let routed = Req {
            route: Some(route),
            status: 503,
            why: Some("memory"),
            ms: 900,
            ..REQ
        };
        for (f, plain, shop) in [
            (serde_json::json!({}), true, true),
            (serde_json::json!({"route": "shop"}), false, true),
            (serde_json::json!({"unmatched": true}), true, false),
            (serde_json::json!({"status": "5xx"}), false, true),
            (serde_json::json!({"status": "200"}), true, false),
            (serde_json::json!({"refused": true}), false, true),
            (serde_json::json!({"min_ms": 500}), false, true),
            (serde_json::json!({"host": "SHOP."}), true, true),
            (serde_json::json!({"host": "blog"}), false, false),
            (serde_json::json!({"path": "car"}), true, true),
            (serde_json::json!({"method": "get"}), true, true),
            (serde_json::json!({"method": "POST"}), false, false),
            (serde_json::json!({"client": "203.0.113.0/24"}), true, true),
            (serde_json::json!({"client": "203.0.113.8"}), false, false),
            // An empty field is no filter.
            (serde_json::json!({"host": " ", "status": ""}), true, true),
        ] {
            assert_eq!(
                (hit(f.clone(), &REQ), hit(f.clone(), &routed)),
                (plain, shop),
                "{f}"
            );
        }
    }

    #[test]
    fn bad_questions_are_explained() {
        let r = Recent::default();
        let t = Instant::now();
        for f in [
            serde_json::json!({"status": "6xx"}),
            serde_json::json!({"status": "+20"}),
            serde_json::json!({"client": "shop"}),
            serde_json::json!({"path": "a\nb"}),
            serde_json::json!({"host": "x".repeat(256)}),
            serde_json::json!({"route": "a", "unmatched": true}),
        ] {
            assert!(
                matches!(r.look_at(&only(f.clone()), t), Err(LookError::Question(_))),
                "{f}"
            );
        }
        assert!(!r.watched(t), "a refused question opens nothing");
        assert!(serde_json::from_str::<Question>(r#"{"filter":{"cookie":"a"}}"#).is_err());
    }

    #[test]
    fn places_are_limited_and_left_ones_taken_over() {
        let r = Recent::default();
        let t = Instant::now();
        let q = |i: usize| only(serde_json::json!({"path": format!("/{i}")}));
        for i in 0..MAX_WATCHES {
            r.look_at(&q(i), t).expect("a place");
        }
        assert_eq!(r.look_at(&q(99), t).err(), Some(LookError::Full));
        // The filter somebody types into is left again and again.
        let later = t + LEFT;
        r.look_at(&q(0), later).expect("still there");
        r.look_at(&q(99), later).expect("takes a left one's place");
        assert_eq!(r.watches.load().len(), MAX_WATCHES);
        assert!(!r.look_at(&q(0), later).expect("kept").0.started);
    }

    #[test]
    fn long_paths_are_cut_at_a_character() {
        assert_eq!(cut("/ab", 3), "/ab");
        assert_eq!(cut("/aé", 3), "/a…");
    }

    #[test]
    fn the_first_reason_stays() {
        let r = because(crate::proxy::status(StatusCode::FORBIDDEN), "asn");
        assert_eq!(why(&because(r, "forward_auth")), Some("asn"));
        let r = because(http::Response::new(()), "forward_auth");
        assert_eq!(why(&because(r, "asn")), Some("forward_auth"));
        assert_eq!(why(&crate::proxy::status(StatusCode::NOT_FOUND)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_watch_cleans_up_without_another_request() {
        // The sweeper sleeps in Tokio's time and compares the clock's, so
        // only its start is seen here; the ends are tested above.
        let r = Arc::new(Recent::default());
        r.look(&all()).expect("answer");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(r.watches.load().len(), 1);
    }
}
