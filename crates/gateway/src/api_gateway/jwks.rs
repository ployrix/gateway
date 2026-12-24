//! JWT providers' public keys: fetched from the provider's JWKS URL (given,
//! or found in the issuer's OpenID Connect discovery document) off the
//! request path, cached in memory, refreshed on a timer and (rate limited)
//! when a token names a key the cache does not have.
//!
//! The fetch is bounded everywhere ([`super::outbound`]): HTTPS GETs with
//! one deadline for the whole fetch, no redirects, a body limit, at most
//! [`MAX_KEYS`] keys, vetted addresses only. A discovery document must name
//! exactly the configured issuer. When fetches fail, the last keys stay in
//! use until `max_stale_seconds` after they were fetched; then tokens are
//! answered 503 until a fetch succeeds.

use super::jwt::{ClaimRules, Jwk, jwk_from_json};
use super::outbound::{OutRequest, Outbound, Target};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::header::HeaderValue;
use ployrix_gateway_config::ConfigError;
use ployrix_gateway_config::api_gateway::{JwtAlgorithm, JwtProvider, check_https_url};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

pub use super::outbound::is_public;

/// Largest JWKS document read.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// Keys kept per provider.
pub const MAX_KEYS: usize = 64;
/// One whole fetch: resolution, connection, TLS, request and body.
const FETCH_DEADLINE: Duration = Duration::from_secs(10);
/// Longest a request waits for a fetch it needs (first keys, unknown kid).
pub const REQUEST_WAIT: Duration = Duration::from_secs(5);
/// Retry interval after a failed scheduled fetch (capped by the refresh).
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30);
/// Largest discovery document read.
pub const MAX_DISCOVERY_BYTES: usize = 64 * 1024;

/// What an issuer's discovery document says (the parts used here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Discovered {
    pub jwks_uri: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

/// The discovery document's URL for `issuer` (OpenID Connect Discovery
/// §4: a trailing `/` of the issuer is removed first).
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Reads a discovery document: its `issuer` must be exactly `issuer`, and
/// every endpoint used must be an `https://` URL.
pub fn parse_discovery(body: &[u8], issuer: &str) -> Result<Discovered, String> {
    if body.len() > MAX_DISCOVERY_BYTES {
        return Err(format!("larger than {MAX_DISCOVERY_BYTES} bytes"));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("not a discovery document: {e}"))?;
    let named = doc
        .get("issuer")
        .and_then(serde_json::Value::as_str)
        .ok_or("the discovery document has no issuer")?;
    if named != issuer {
        return Err(format!(
            "the discovery document names another issuer ({:?}); it must be exactly the configured one",
            named.chars().take(200).collect::<String>()
        ));
    }
    let url = |field: &str, required: bool| -> Result<Option<String>, String> {
        match doc.get(field) {
            None | Some(serde_json::Value::Null) if !required => Ok(None),
            Some(serde_json::Value::String(u)) => check_https_url(u)
                .map(|()| Some(u.clone()))
                .map_err(|e| format!("{field} {e}")),
            _ => Err(format!("the discovery document has no usable {field}")),
        }
    };
    Ok(Discovered {
        jwks_uri: url("jwks_uri", true)?.unwrap_or_default(),
        authorization_endpoint: url("authorization_endpoint", false)?,
        token_endpoint: url("token_endpoint", false)?,
        end_session_endpoint: url("end_session_endpoint", false)?,
    })
}

/// The keys of one fetch.
#[derive(Debug)]
pub struct KeySet {
    pub keys: Vec<Jwk>,
    pub fetched: Instant,
    pub fetched_unix: u64,
}

impl KeySet {
    /// Keys that may verify a token with `kid` and `alg`. Without a `kid`,
    /// only an unambiguous single fitting key is used.
    pub fn candidates(&self, kid: Option<&str>, alg: JwtAlgorithm) -> Vec<&Jwk> {
        let fitting = self.keys.iter().filter(|k| k.fits(alg));
        match kid {
            Some(kid) => fitting.filter(|k| k.kid.as_deref() == Some(kid)).collect(),
            None => {
                let all: Vec<&Jwk> = fitting.collect();
                if all.len() == 1 { all } else { Vec::new() }
            }
        }
    }

    pub fn has_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }
}

/// What `/api-gateway/jwt-providers` reports per provider.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub id: String,
    pub issuer: String,
    /// The configured URL, or the one the discovery document named (empty
    /// until it is known).
    pub jwks_url: String,
    /// The JWKS URL comes from the issuer's discovery document.
    pub discovery: bool,
    /// `ok`, `pending` (no keys yet), `stale` (last fetch failed, keys
    /// still in use) or `unavailable` (no usable keys: tokens get 503).
    pub state: &'static str,
    pub keys: usize,
    pub key_ids: Vec<String>,
    pub fetched_at_unix: Option<u64>,
    pub age_seconds: Option<u64>,
    pub fetches: u64,
    pub failures: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
struct Counters {
    fetches: u64,
    failures: u64,
    last_error: Option<String>,
    /// When a request last made the gateway fetch (unknown `kid`, no or
    /// old keys); scheduled fetches do not count.
    last_on_demand: Option<Instant>,
}

/// One provider: its settings, the cached keys and the refresh task.
#[derive(Debug)]
pub struct Provider {
    pub id: Box<str>,
    /// The document's entry, to tell whether a new document changed it.
    spec: JwtProvider,
    pub rules: ClaimRules,
    pub algorithms: Box<[JwtAlgorithm]>,
    /// The configured JWKS URL; `None`: discovered from the issuer.
    jwks: Option<Target>,
    /// The issuer's discovery document, fetched with the keys (`None`
    /// until then, and always for a configured JWKS URL).
    discovered: ArcSwapOption<Discovered>,
    /// TLS trust (re-read at every scheduled refresh) and address policy.
    outbound: Outbound,
    refresh: Duration,
    min_refetch: Duration,
    max_stale: Duration,
    keys: ArcSwapOption<KeySet>,
    /// One fetch at a time; requests that need keys wait on it.
    fetching: tokio::sync::Mutex<()>,
    counters: Mutex<Counters>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Provider {
    fn drop(&mut self) {
        if let Some(t) = self.task.get_mut().ok().and_then(Option::take) {
            t.abort();
        }
    }
}

/// What a request gets from [`Provider::keys_for`].
#[derive(Debug)]
pub enum Keys {
    Ready(Arc<KeySet>),
    /// No keys, or only keys older than `max_stale_seconds`.
    Unavailable,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Provider {
    /// Builds a provider from a validated entry; reads `ca_bundle` (the
    /// control path, never per request). `at` is the entry's path for
    /// errors.
    pub fn new(p: &JwtProvider, at: &str) -> Result<Self, ConfigError> {
        let err = |path: &str, message: String| ConfigError {
            path: format!("{at}.{path}"),
            message,
        };
        let jwks = match &p.jwks_url {
            Some(u) => Some(Target::parse(u).map_err(|e| err("jwks_url", e))?),
            None => {
                Target::parse(&discovery_url(&p.issuer)).map_err(|e| err("issuer", e))?;
                None
            }
        };
        let outbound =
            Outbound::new(p.ca_bundle.as_deref(), p.allow_private_addresses).map_err(|e| {
                err(
                    if p.ca_bundle.is_some() {
                        "ca_bundle"
                    } else {
                        "jwks_url"
                    },
                    e,
                )
            })?;
        Ok(Self {
            id: p.id.as_str().into(),
            rules: ClaimRules {
                issuer: p.issuer.clone(),
                audiences: p.audiences.clone(),
                leeway: p.leeway_seconds.into(),
                consumer_claim: p.consumer_claim.clone(),
                scope_claim: p.scope_claim.clone(),
                groups_claim: None,
            },
            algorithms: p.algorithms.clone().into_boxed_slice(),
            spec: p.clone(),
            jwks,
            discovered: ArcSwapOption::empty(),
            outbound,
            refresh: Duration::from_secs(p.refresh_seconds.into()),
            min_refetch: Duration::from_secs(p.min_refetch_seconds.into()),
            max_stale: Duration::from_secs(p.max_stale_seconds.into()),
            keys: ArcSwapOption::empty(),
            fetching: tokio::sync::Mutex::new(()),
            counters: Mutex::new(Counters::default()),
            task: Mutex::new(None),
        })
    }

    /// The tenant whose routes may use this provider, if bound.
    pub fn tenant(&self) -> Option<&str> {
        self.spec.tenant.as_deref()
    }

    fn counters(&self) -> std::sync::MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The keys a request may use now.
    pub fn current(&self) -> Keys {
        match self.keys.load_full() {
            Some(k) if k.fetched.elapsed() <= self.max_stale => Keys::Ready(k),
            _ => Keys::Unavailable,
        }
    }

    /// The keys for a token with `kid`: the cached ones, or (when there
    /// are none, they are older than the refresh interval, or `kid` is not
    /// among them) the result of a new fetch, at most one per
    /// `min_refetch_seconds` and never waiting longer than
    /// [`REQUEST_WAIT`].
    pub async fn keys_for(&self, kid: Option<&str>) -> Keys {
        let seen = self.keys.load_full();
        let wanted = match &seen {
            None => true,
            Some(k) => k.fetched.elapsed() > self.refresh || kid.is_some_and(|kid| !k.has_kid(kid)),
        };
        if wanted {
            // With usable keys cached, a request never queues behind a
            // fetch in flight: it is answered from the cache (an unknown
            // `kid` is a 401) instead of waiting up to `REQUEST_WAIT`. Only
            // a request that has no usable keys waits for the fetch.
            let wait = matches!(self.current(), Keys::Unavailable);
            let _ = tokio::time::timeout(REQUEST_WAIT, self.refetch(seen.as_ref(), wait)).await;
        }
        self.current()
    }

    /// Fetches unless another fetch replaced `seen` meanwhile or a request
    /// made one less than `min_refetch_seconds` ago.
    async fn refetch(&self, seen: Option<&Arc<KeySet>>, wait: bool) {
        let _one = if wait {
            self.fetching.lock().await
        } else {
            match self.fetching.try_lock() {
                Ok(g) => g,
                Err(_) => return,
            }
        };
        let now = self.keys.load_full();
        let replaced = match (seen, &now) {
            (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
            (None, Some(_)) => true,
            _ => false,
        };
        if replaced {
            return;
        }
        {
            let mut c = self.counters();
            if c.last_on_demand
                .is_some_and(|t| t.elapsed() < self.min_refetch)
            {
                return;
            }
            c.last_on_demand = Some(Instant::now());
        }
        self.fetch_and_store().await;
    }

    /// One fetch; the keys are replaced only on success. Call with
    /// `fetching` held.
    async fn fetch_and_store(&self) -> bool {
        let result = match tokio::time::timeout(FETCH_DEADLINE, self.fetch()).await {
            Ok(r) => r,
            Err(_) => Err(format!("timed out after {}s", FETCH_DEADLINE.as_secs())),
        };
        let mut c = self.counters();
        c.fetches += 1;
        match result {
            Ok(keys) => {
                c.last_error = None;
                drop(c);
                self.keys.store(Some(Arc::new(KeySet {
                    keys,
                    fetched: Instant::now(),
                    fetched_unix: now_unix(),
                })));
                true
            }
            Err(e) => {
                tracing::warn!(provider = %self.id, error = %e, "JWKS fetch failed; keeping the last keys");
                c.failures += 1;
                c.last_error = Some(e);
                false
            }
        }
    }

    /// The issuer's discovery document (when the provider has no JWKS
    /// URL, it is fetched with every key fetch).
    pub fn discovered(&self) -> Option<Arc<Discovered>> {
        self.discovered.load_full()
    }

    async fn get(
        &self,
        target: &Target,
        accept: &'static str,
        max: usize,
    ) -> Result<Bytes, String> {
        let req = OutRequest {
            method: http::Method::GET,
            target,
            headers: vec![(http::header::ACCEPT, HeaderValue::from_static(accept))],
            body: None,
            max_body: max,
        };
        let (status, body) = self.outbound.send(&req).await?;
        if status != http::StatusCode::OK {
            return Err(format!("{} answered {status}", target.host));
        }
        Ok(body)
    }

    async fn fetch(&self) -> Result<Vec<Jwk>, String> {
        let discovered_target;
        let target = match &self.jwks {
            Some(t) => t,
            None => {
                let at = Target::parse(&discovery_url(&self.spec.issuer))?;
                let body = self
                    .get(&at, "application/json", MAX_DISCOVERY_BYTES)
                    .await
                    .map_err(|e| format!("discovery: {e}"))?;
                let d = parse_discovery(&body, &self.spec.issuer)?;
                discovered_target = Target::parse(&d.jwks_uri)?;
                self.discovered.store(Some(Arc::new(d)));
                &discovered_target
            }
        };
        let body = self
            .get(
                target,
                "application/jwk-set+json, application/json",
                MAX_JWKS_BYTES,
            )
            .await
            .map_err(|e| format!("reading the JWKS: {e}"))?;
        parse_jwks(&body)
    }

    /// A scheduled refresh: the CA bundle is read again (when the provider
    /// has one), then the keys are fetched. Call with `fetching` held.
    async fn refresh_locked(&self) -> bool {
        self.outbound.reload_ca(&self.id).await;
        self.fetch_and_store().await
    }

    /// One scheduled refresh now (tests).
    #[doc(hidden)]
    pub async fn refresh_now(&self) -> bool {
        let _one = self.fetching.lock().await;
        self.refresh_locked().await
    }

    /// Starts the refresh task (once).
    fn start(self: &Arc<Self>) {
        let mut slot = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let me: Weak<Self> = Arc::downgrade(self);
        *slot = Some(tokio::spawn(async move {
            loop {
                let Some(p) = me.upgrade() else { return };
                let wait = {
                    let _one = p.fetching.lock().await;
                    // A request may have fetched just now.
                    let age = p.keys.load().as_ref().map(|k| k.fetched.elapsed());
                    match age {
                        Some(age) if age < p.refresh => p.refresh - age,
                        _ if p.refresh_locked().await => p.refresh,
                        _ => p.refresh.min(RETRY_AFTER_FAILURE),
                    }
                };
                drop(p);
                tokio::time::sleep(wait).await;
            }
        }));
    }

    fn running(&self) -> bool {
        self.task
            .lock()
            .map(|t| t.as_ref().is_some_and(|t| !t.is_finished()))
            .unwrap_or(false)
    }

    pub fn status(&self) -> ProviderStatus {
        let c = self.counters();
        let keys = self.keys.load_full();
        let state = match (&keys, self.current()) {
            (None, _) if c.fetches == 0 || c.last_error.is_none() => "pending",
            (_, Keys::Unavailable) => "unavailable",
            (Some(_), Keys::Ready(_)) if c.last_error.is_some() => "stale",
            _ => "ok",
        };
        ProviderStatus {
            id: self.id.to_string(),
            issuer: self.spec.issuer.clone(),
            jwks_url: match &self.spec.jwks_url {
                Some(u) => u.clone(),
                None => self
                    .discovered
                    .load()
                    .as_ref()
                    .map(|d| d.jwks_uri.clone())
                    .unwrap_or_default(),
            },
            discovery: self.spec.jwks_url.is_none(),
            state,
            keys: keys.as_ref().map_or(0, |k| k.keys.len()),
            key_ids: keys
                .as_ref()
                .map(|k| k.keys.iter().filter_map(|j| j.kid.clone()).collect())
                .unwrap_or_default(),
            fetched_at_unix: keys.as_ref().map(|k| k.fetched_unix),
            age_seconds: keys.as_ref().map(|k| k.fetched.elapsed().as_secs()),
            fetches: c.fetches,
            failures: c.failures,
            last_error: c.last_error.clone(),
        }
    }

    /// Makes the cached keys look `by` older and forgets the last fetch a
    /// request made (tests of staleness and of the refetch limit).
    #[doc(hidden)]
    pub fn backdate(&self, by: Duration) {
        if let Some(k) = self.keys.load_full() {
            let fetched = k.fetched.checked_sub(by).unwrap_or(k.fetched);
            self.keys.store(Some(Arc::new(KeySet {
                keys: k.keys.clone(),
                fetched,
                fetched_unix: k.fetched_unix.saturating_sub(by.as_secs()),
            })));
        }
        self.counters().last_on_demand = None;
    }
}

/// The JWKS document's usable keys.
pub fn parse_jwks(body: &[u8]) -> Result<Vec<Jwk>, String> {
    if body.len() > MAX_JWKS_BYTES {
        return Err(format!("larger than {MAX_JWKS_BYTES} bytes"));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("not a JWKS document: {e}"))?;
    let list = doc
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or("not a JWKS document: no \"keys\" array")?;
    if list.len() > MAX_KEYS {
        return Err(format!("more than {MAX_KEYS} keys"));
    }
    let keys: Vec<Jwk> = list.iter().filter_map(jwk_from_json).collect();
    if keys.is_empty() {
        return Err("no usable signature key (RSA, P-256, P-384 or Ed25519)".into());
    }
    Ok(keys)
}

/// The providers of the live document, by id, kept across reloads while
/// their settings do not change (their keys and tasks with them).
#[derive(Debug, Default)]
pub struct Registry {
    live: Mutex<HashMap<Box<str>, Arc<Provider>>>,
}

impl Registry {
    /// Providers for `entries`: the running one where the entry did not
    /// change, a new one otherwise. Nothing starts and nothing is
    /// replaced until [`Registry::commit`].
    pub fn prepare(
        &self,
        entries: &[JwtProvider],
    ) -> Result<HashMap<Box<str>, Arc<Provider>>, ConfigError> {
        self.prepare_keyed(entries.iter().enumerate().map(|(i, p)| {
            (
                p.id.clone(),
                p.clone(),
                format!("api_gateway.jwt_providers[{i}]"),
            )
        }))
    }

    /// As [`Registry::prepare`], for entries under registry keys of the
    /// caller's choosing (OpenID Connect clients use `oidc:<id>`), each with
    /// the path its errors are reported at.
    pub fn prepare_keyed(
        &self,
        entries: impl Iterator<Item = (String, JwtProvider, String)>,
    ) -> Result<HashMap<Box<str>, Arc<Provider>>, ConfigError> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        for (key, p, at) in entries {
            let provider = match live.get(key.as_str()) {
                Some(running) if running.spec == p => running.clone(),
                _ => Arc::new(Provider::new(&p, &at)?),
            };
            out.insert(key.into_boxed_str(), provider);
        }
        Ok(out)
    }

    /// Makes `next` the live set: new providers start fetching, removed
    /// or replaced ones stop.
    pub fn commit(&self, next: &HashMap<Box<str>, Arc<Provider>>) {
        let old = {
            let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *live, next.clone())
        };
        for p in next.values() {
            p.start();
        }
        for (id, p) in old {
            if next.get(&id).is_none_or(|n| !Arc::ptr_eq(n, &p))
                && let Some(t) = p.task.lock().ok().and_then(|mut t| t.take())
            {
                t.abort();
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<Provider>> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    pub fn statuses(&self) -> Vec<ProviderStatus> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<_> = live.values().map(|p| p.status()).collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// (running refresh tasks, providers, cached keys).
    pub fn footprint(&self) -> (usize, usize, usize) {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        (
            live.values().filter(|p| p.running()).count(),
            live.len(),
            live.values()
                .map(|p| p.keys.load().as_ref().map_or(0, |k| k.keys.len()))
                .sum(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_pass() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "192.0.0.8",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "64:ff9b:1:ffff::1",
            "2002:808:808::1",
            "2002:7f00:1::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "fec0::1",
            "feff::1",
            "100::1",
            "100::ffff",
            "2001:db8:1234::1",
            "::10.0.0.1",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        for a in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
            "2001:4860:4860::8888",
            "100:0:0:1::1",
        ] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn discovery_documents_must_name_the_issuer_exactly() {
        let iss = "https://idp.test/realms/main";
        assert_eq!(
            discovery_url("https://idp.test/realms/main/"),
            "https://idp.test/realms/main/.well-known/openid-configuration"
        );
        let doc = |issuer: &str, jwks: &str| {
            serde_json::json!({"issuer": issuer, "jwks_uri": jwks,
                "authorization_endpoint": "https://idp.test/auth",
                "token_endpoint": "https://idp.test/token"})
            .to_string()
        };
        let d = parse_discovery(doc(iss, "https://idp.test/certs").as_bytes(), iss).unwrap();
        assert_eq!(d.jwks_uri, "https://idp.test/certs");
        assert_eq!(d.token_endpoint.as_deref(), Some("https://idp.test/token"));
        for other in [
            "https://idp.test/realms/main/",
            "https://IDP.test/realms/main",
            "https://evil.test/realms/main",
            "",
        ] {
            let e =
                parse_discovery(doc(other, "https://idp.test/certs").as_bytes(), iss).unwrap_err();
            assert!(e.contains("another issuer"), "{other}: {e}");
        }
        assert!(parse_discovery(doc(iss, "http://idp.test/certs").as_bytes(), iss).is_err());
        assert!(parse_discovery(b"{\"jwks_uri\": \"https://a.test/\"}", iss).is_err());
        assert!(parse_discovery(&vec![b' '; MAX_DISCOVERY_BYTES + 1], iss).is_err());
    }

    #[test]
    fn jwks_documents_are_bounded() {
        assert!(parse_jwks(b"{}").is_err());
        assert!(parse_jwks(b"[]").is_err());
        assert!(parse_jwks(br#"{"keys": []}"#).is_err());
        assert!(parse_jwks(br#"{"keys": [{"kty": "oct", "k": "AA"}]}"#).is_err());
        let many =
            serde_json::json!({"keys": vec![serde_json::json!({"kty": "oct"}); MAX_KEYS + 1]});
        assert!(
            parse_jwks(&serde_json::to_vec(&many).unwrap())
                .unwrap_err()
                .contains("more than")
        );
        assert!(parse_jwks(&vec![b' '; MAX_JWKS_BYTES + 1]).is_err());
    }
}
