//! OAuth 2.0 token introspection (RFC 7662) for opaque access tokens.
//!
//! A token is looked up in a cache by its SHA-256 (the token itself is
//! never stored or logged); on a miss the gateway asks the provider's
//! introspection endpoint as a confidential client (secret read from a
//! file), through [`super::outbound`] with the provider's timeout. Active
//! answers are cached for `cache_seconds` but never past the token's
//! `exp`; inactive ones for `negative_cache_seconds` (at most 30 s); a
//! failed call (timeout, network, a non-200 answer) is not cached and the
//! request gets 503. At most [`MAX_CONCURRENT`] calls per provider run at
//! once. Active and inactive answers are cached apart, each at most
//! `max_cache_entries`: anyone can send junk tokens and fill the inactive
//! side, which never pushes out an active answer. Every unknown token
//! costs a call to the provider, so routes should rate limit by address
//! first (`rate_limit` with key `ip`; a document without one is warned
//! about).

use super::outbound::{OutRequest, Outbound, SecretFile, Target, client_basic, form};
use crate::seldom::Seldom;
use http::header::{self, HeaderValue};
use ployrix_gateway_config::ConfigError;
use ployrix_gateway_config::api_gateway::{ClientAuth, IntrospectionProvider};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest introspection answer read.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// Introspection calls in flight per provider; further requests wait for
/// a slot within the timeout.
pub const MAX_CONCURRENT: usize = 64;
/// Scopes read from one answer.
const MAX_SCOPES: usize = 64;

/// What an active token is.
#[derive(Debug)]
pub struct Active {
    pub subject: Option<String>,
    pub scopes: Vec<String>,
}

/// The provider's verdict on a token.
#[derive(Debug, Clone)]
pub enum Verdict {
    Active(Arc<Active>),
    Inactive,
    /// The provider could not be asked (timeout, network, error answer).
    Unavailable,
}

#[derive(Debug, Default)]
struct Counters {
    calls: u64,
    failures: u64,
    hits: u64,
    last_error: Option<String>,
}

/// An active answer and until when it is reused.
type CachedActive = (Instant, Arc<Active>);

/// One introspection provider.
#[derive(Debug)]
pub struct Introspector {
    pub id: Box<str>,
    spec: IntrospectionProvider,
    target: Target,
    outbound: Outbound,
    secret: SecretFile,
    timeout: Duration,
    /// Active answers by token digest, and until when.
    active: Mutex<HashMap<[u8; 32], CachedActive>>,
    /// Inactive answers by token digest: until when.
    inactive: Mutex<HashMap<[u8; 32], Instant>>,
    slots: tokio::sync::Semaphore,
    counters: Mutex<Counters>,
    /// What the log hears of it.
    told: Seldom,
}

/// What `/api-gateway/providers` reports per introspection provider.
#[derive(Debug, Serialize)]
pub struct IntrospectionStatus {
    pub id: String,
    pub introspection_url: String,
    pub cached: usize,
    pub calls: u64,
    pub cache_hits: u64,
    pub failures: u64,
    pub last_error: Option<String>,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Introspector {
    pub fn new(p: &IntrospectionProvider, at: &str) -> Result<Self, ConfigError> {
        let err = |path: &str, message: String| ConfigError {
            path: format!("{at}.{path}"),
            message,
        };
        let target =
            Target::parse(&p.introspection_url).map_err(|e| err("introspection_url", e))?;
        let outbound = Outbound::new(p.ca_bundle.as_deref(), p.allow_private_addresses)
            .map_err(|e| err("ca_bundle", e))?;
        Ok(Self {
            id: p.id.as_str().into(),
            spec: p.clone(),
            target,
            outbound,
            secret: SecretFile::default(),
            timeout: Duration::from_millis(p.timeout_ms.into()),
            active: Mutex::default(),
            inactive: Mutex::default(),
            slots: tokio::sync::Semaphore::new(MAX_CONCURRENT),
            counters: Mutex::default(),
            told: Seldom::default(),
        })
    }

    pub fn spec(&self) -> &IntrospectionProvider {
        &self.spec
    }

    pub fn tenant(&self) -> Option<&str> {
        self.spec.tenant.as_deref()
    }

    fn counters(&self) -> std::sync::MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn cached(&self, digest: &[u8; 32]) -> Option<Verdict> {
        let now = Instant::now();
        if let Some((until, a)) = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
            && *until > now
        {
            return Some(Verdict::Active(a.clone()));
        }
        let inactive = self.inactive.lock().unwrap_or_else(|e| e.into_inner());
        inactive
            .get(digest)
            .is_some_and(|until| *until > now)
            .then_some(Verdict::Inactive)
    }

    /// Caches an answer (`None`: inactive) in its own side of the cache.
    fn remember(&self, digest: [u8; 32], ttl: Duration, active: Option<Arc<Active>>) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let max = self.spec.max_cache_entries as usize;
        match active {
            Some(a) => {
                self.inactive
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&digest);
                let mut cache = self.active.lock().unwrap_or_else(|e| e.into_inner());
                make_room(&mut cache, &digest, max, |(until, _)| *until > now);
                cache.insert(digest, (now + ttl, a));
            }
            None => {
                self.active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&digest);
                let mut cache = self.inactive.lock().unwrap_or_else(|e| e.into_inner());
                make_room(&mut cache, &digest, max, |until| *until > now);
                cache.insert(digest, now + ttl);
            }
        }
    }

    /// The verdict on `token`.
    pub async fn check(&self, token: &str) -> Verdict {
        let digest = super::key_digest(token);
        if let Some(v) = self.cached(&digest) {
            self.counters().hits += 1;
            return v;
        }
        let asked = tokio::time::timeout(self.timeout, async {
            let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
            self.ask(token).await
        })
        .await
        .unwrap_or_else(|_| Err(format!("no answer within {} ms", self.timeout.as_millis())));
        let mut c = self.counters();
        c.calls += 1;
        let answer = match asked {
            Ok(a) => {
                c.last_error = None;
                a
            }
            Err(e) => {
                self.told.say(|not_logged| {
                    tracing::warn!(provider = %self.id, error = %e, not_logged, "token introspection failed");
                });
                c.failures += 1;
                c.last_error = Some(e);
                return Verdict::Unavailable;
            }
        };
        drop(c);
        let now = now_unix();
        match judge(&self.spec, &answer, now) {
            Some((active, exp)) => {
                let mut ttl = u64::from(self.spec.cache_seconds);
                if let Some(exp) = exp {
                    ttl = ttl.min(exp.saturating_sub(now));
                }
                let active = Arc::new(active);
                self.remember(digest, Duration::from_secs(ttl), Some(active.clone()));
                Verdict::Active(active)
            }
            None => {
                self.remember(
                    digest,
                    Duration::from_secs(self.spec.negative_cache_seconds.into()),
                    None,
                );
                Verdict::Inactive
            }
        }
    }

    /// One call; the answer's JSON object.
    async fn ask(&self, token: &str) -> Result<serde_json::Value, String> {
        let secret = self
            .secret
            .get(&self.spec.client_secret_file)
            .await
            .map_err(|e| format!("client secret: {e}"))?;
        let mut headers = vec![
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            ),
            (header::ACCEPT, HeaderValue::from_static("application/json")),
        ];
        let mut pairs: Vec<(&str, &str)> =
            vec![("token", token), ("token_type_hint", "access_token")];
        match self.spec.client_auth {
            ClientAuth::Basic => {
                headers.push((
                    header::AUTHORIZATION,
                    client_basic(&self.spec.client_id, &secret)?,
                ));
            }
            ClientAuth::Post => {
                pairs.push(("client_id", &self.spec.client_id));
                pairs.push(("client_secret", &secret));
            }
        }
        let req = OutRequest {
            method: http::Method::POST,
            target: &self.target,
            headers,
            body: Some(form(&pairs)),
            max_body: MAX_ANSWER_BYTES,
        };
        let (status, body) = self.outbound.send(&req).await?;
        if status != http::StatusCode::OK {
            return Err(format!("{} answered {status}", self.target.host));
        }
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| format!("not an introspection answer: {e}"))?;
        if !v.is_object() {
            return Err("not an introspection answer: not a JSON object".into());
        }
        Ok(v)
    }

    pub fn status(&self) -> IntrospectionStatus {
        let c = self.counters();
        IntrospectionStatus {
            id: self.id.to_string(),
            introspection_url: self.spec.introspection_url.clone(),
            cached: self.cached_len(),
            calls: c.calls,
            cache_hits: c.hits,
            failures: c.failures,
            last_error: c.last_error.clone(),
        }
    }

    /// Cached answers, active and inactive.
    pub fn cached_len(&self) -> usize {
        self.active.lock().map_or(0, |m| m.len()) + self.inactive.lock().map_or(0, |m| m.len())
    }
}

/// Room for `digest` in a cache of at most `max`: expired entries go
/// first; when it is still full of live ones, one goes (answers are only a
/// shortcut: a dropped token is asked about again).
fn make_room<V>(
    cache: &mut HashMap<[u8; 32], V>,
    digest: &[u8; 32],
    max: usize,
    live: impl Fn(&V) -> bool,
) {
    if cache.len() < max || cache.contains_key(digest) {
        return;
    }
    cache.retain(|_, v| live(v));
    if cache.len() >= max
        && let Some(k) = cache.keys().next().copied()
    {
        cache.remove(&k);
    }
}

/// An answer's verdict: `Some((active, exp))` when it says `active: true`
/// and passes the provider's rules (`exp`, `nbf`, `iss`, `aud`); `None`
/// otherwise.
fn judge(
    p: &IntrospectionProvider,
    v: &serde_json::Value,
    now: u64,
) -> Option<(Active, Option<u64>)> {
    if v.get("active") != Some(&serde_json::Value::Bool(true)) {
        return None;
    }
    let leeway = u64::from(p.leeway_seconds);
    let exp = v.get("exp").and_then(serde_json::Value::as_u64);
    if v.get("exp").is_some() && exp.is_none() {
        return None;
    }
    if exp.is_some_and(|e| now >= e.saturating_add(leeway)) {
        return None;
    }
    if v.get("nbf")
        .is_some_and(|n| n.as_u64().is_none_or(|n| n > now.saturating_add(leeway)))
    {
        return None;
    }
    if let Some(iss) = &p.issuer
        && v.get("iss").and_then(serde_json::Value::as_str) != Some(iss.as_str())
    {
        return None;
    }
    if !p.audiences.is_empty() {
        let ok = match v.get("aud") {
            Some(serde_json::Value::String(a)) => p.audiences.iter().any(|x| x == a),
            Some(serde_json::Value::Array(list)) => list
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|a| p.audiences.iter().any(|x| x == a)),
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    let subject = v
        .get(&p.consumer_claim)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .map(str::to_owned);
    let scopes = match v.get(&p.scope_claim) {
        Some(serde_json::Value::String(s)) => s
            .split(' ')
            .filter(|s| !s.is_empty())
            .take(MAX_SCOPES)
            .map(str::to_owned)
            .collect(),
        Some(serde_json::Value::Array(list)) => list
            .iter()
            .filter_map(serde_json::Value::as_str)
            .take(MAX_SCOPES)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    Some((Active { subject, scopes }, exp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn provider() -> IntrospectionProvider {
        serde_json::from_value(json!({
            "id": "as", "introspection_url": "https://as.test/introspect",
            "client_id": "gw", "client_secret_file": "/s",
            "issuer": "https://as.test", "audiences": ["orders"]
        }))
        .unwrap()
    }

    #[test]
    fn answers_are_judged_strictly() {
        let p = provider();
        let now = 1_000_000;
        let good = json!({"active": true, "iss": "https://as.test", "aud": ["x", "orders"],
            "sub": "svc", "scope": "a b", "exp": now + 60});
        let (a, exp) = judge(&p, &good, now).expect("active");
        assert_eq!(a.subject.as_deref(), Some("svc"));
        assert_eq!(a.scopes, ["a", "b"]);
        assert_eq!(exp, Some(now + 60));
        let with = |k: &str, v: serde_json::Value| {
            let mut g = good.clone();
            g[k] = v;
            g
        };
        for bad in [
            json!({"active": false}),
            with("active", json!("true")),
            with("iss", json!("https://other.test")),
            with("aud", json!("billing")),
            with("exp", json!(now - 31)),
            with("exp", json!("soon")),
            with("nbf", json!(now + 31)),
        ] {
            assert!(judge(&p, &bad, now).is_none(), "{bad}");
        }
        // Inside the leeway.
        assert!(judge(&p, &with("exp", json!(now - 5)), now).is_some());
    }

    #[test]
    fn inactive_answers_never_push_out_active_ones() {
        let mut p = provider();
        p.max_cache_entries = 100;
        let i = Introspector::new(&p, "t").expect("introspector");
        let active = Arc::new(Active {
            subject: Some("svc".into()),
            scopes: vec![],
        });
        let ttl = Duration::from_secs(60);
        for n in 0..100 {
            let d = crate::api_gateway::key_digest(&format!("good-{n}"));
            i.remember(d, ttl, Some(active.clone()));
        }
        // A flood of junk tokens: inactive answers.
        for n in 0..10_000 {
            let d = crate::api_gateway::key_digest(&format!("junk-{n}"));
            i.remember(d, Duration::from_secs(30), None);
        }
        for n in 0..100 {
            let d = crate::api_gateway::key_digest(&format!("good-{n}"));
            assert!(
                matches!(i.cached(&d), Some(Verdict::Active(_))),
                "active answer {n} was pushed out"
            );
        }
        assert!(i.cached_len() <= 200, "{}", i.cached_len());
    }
}
