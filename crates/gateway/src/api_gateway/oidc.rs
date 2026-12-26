//! Browser login with OpenID Connect (`middlewares.oidc`): the
//! authorization code flow with PKCE (S256), `state` bound to the browser
//! by a sealed login cookie, and `nonce` checked in the ID token.
//!
//! - A request without a session: GET and HEAD are sent to the provider's
//!   `authorization_endpoint`; other methods get 401. The login in
//!   progress (state, nonce, PKCE verifier, return path, redirect URI and
//!   an expiry ten minutes ahead) is not kept by the gateway: it travels
//!   in the login cookie, sealed with AES-256-GCM (`ring::aead`, a random
//!   nonce per cookie, a key derived from the cookie key with HKDF-SHA256).
//!   Starting logins therefore costs the gateway no memory, and nobody can
//!   push another browser's login out.
//! - `redirect_path`: the provider's answer. The login cookie must open and
//!   be unexpired, the `state` must be the cookie's, and the state must not
//!   have been used (used states are remembered until they expire, bounded
//!   by `max_pending`); the code is exchanged at the `token_endpoint` (with
//!   the code verifier and, for a confidential client, the secret); the ID
//!   token is verified like any JWT of the provider (signature with its
//!   JWKS, exact `iss`, `aud` the client id, `exp`), its `nonce` must be
//!   the login's, and its `azp`, when present (required with several
//!   audiences), the client id. Then a session is kept in memory (bounded
//!   by `max_sessions`, at most `max_sessions_per_subject` per user; a
//!   full store refuses a new login with 503 rather than end another
//!   user's session) and the browser is sent back to the path it first
//!   asked for (a path on the same host, never a URL from a parameter).
//!   The e-mail is kept only when `email_verified` is `true`.
//! - A session whose provider gave a refresh token is confirmed with it each
//!   time the access token runs out (at most an hour apart), before the
//!   request that finds it due goes on: a provider that answers
//!   `invalid_grant` ends the session, and a new ID token brings the
//!   user's current groups. A provider that cannot be asked leaves it as it
//!   is until a minute later. It never outlives `session_seconds`.
//! - `logout_path`: POST only, from the site itself (`Origin` of the
//!   request's own `https` origin, or, without `Origin`,
//!   `Sec-Fetch-Site: same-origin`); the session ends and the browser goes
//!   to the provider's `end_session_endpoint`, when it has one, so that the
//!   next visit asks who is there, or to `post_logout_path` (303). Anything
//!   else cannot log a user out.
//!
//! Cookies are `__Host-` cookies (Secure, Path=/, no Domain), HttpOnly,
//! SameSite=Lax (the provider's redirect back is a cross-site top-level
//! navigation). The session cookie carries a random id with an
//! HMAC-SHA256 tag of the gateway's key (`ring::hmac`); a tampered cookie
//! is no session. The gateway's cookies are removed from the request sent
//! upstream. Nothing here logs a code, a token or a cookie.

mod sessions;

pub use sessions::Session;
use sessions::{Bounded, Sessions, Tokens};

use super::jwks::{self, Provider};
use super::jwt;
use super::outbound::{OutRequest, Outbound, SecretFile, Target, client_basic, form, form_encode};
use crate::client::{Body, empty};
use crate::proxy::status;
use crate::seldom::Seldom;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use ployrix_gateway_config::ConfigError;
use ployrix_gateway_config::api_gateway::{ClientAuth, JwtProvider, OidcClient, is_local_path};
use ring::aead::{self, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a login may take, from the redirect to the provider back to
/// the callback.
pub const LOGIN_TTL: Duration = Duration::from_secs(600);
/// Longest time between two confirmations of a session at the provider.
const MAX_CHECK_SECONDS: u64 = 3_600;
/// A provider that could not be asked is asked again after this.
const RECHECK_SECONDS: u64 = 60;
/// How long a provider may refuse the gateway itself (a client secret being
/// changed) before the sessions it no longer confirms end.
const REFUSED_SECONDS: u64 = 15 * 60;
/// The code exchange: connection, request and answer.
const EXCHANGE_DEADLINE: Duration = Duration::from_secs(10);
/// Largest token endpoint answer read.
const MAX_TOKEN_ANSWER: usize = 128 * 1024;
/// Largest ID token read: it comes from the provider itself, and 200 groups
/// (as many as Entra ID puts in one) do not fit a request's header.
const MAX_ID_TOKEN: usize = 32 * 1024;
/// Largest cookie key file read.
const MAX_KEY_FILE: u64 = 4_096;
/// Largest sealed login (JSON) put in a cookie: with the nonce, the tag
/// and base64 the cookie stays under the 4,096 bytes browsers keep.
const MAX_LOGIN_PLAIN: usize = 2_880;
/// Random bytes in front of a sealed login that make its key.
const LOGIN_SALT: usize = 16;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A login in progress, sealed in the browser's login cookie.
#[derive(Serialize, Deserialize)]
struct Login {
    /// Unix seconds from which the login is refused.
    exp: u64,
    /// base64url of 32 random bytes, as sent to the provider.
    state: String,
    verifier: String,
    nonce: String,
    return_to: String,
    redirect_uri: String,
}

/// One OpenID Connect client and its logins and sessions.
pub struct Client {
    pub id: Box<str>,
    spec: OidcClient,
    provider: Arc<Provider>,
    rules: jwt::ClaimRules,
    outbound: Outbound,
    secret: SecretFile,
    key: ring::hmac::Key,
    /// Seals the login cookie.
    login_keys: ring::hkdf::Prk,
    rng: SystemRandom,
    sessions: Mutex<Sessions>,
    /// States of logins already used (until their expiry).
    used: Mutex<Bounded<u64>>,
    cookie: String,
    login_cookie: String,
    logins: AtomicU64,
    failures: AtomicU64,
    renewals: AtomicU64,
    /// Sessions the provider ended.
    ended: AtomicU64,
    /// When a provider that cannot be asked was last logged.
    warned: AtomicU64,
    /// What the log hears of logins.
    told: Seldom,
    /// Any visitor can have a login refused: that is not to use up what is
    /// said of faults here.
    told_refused: Seldom,
    /// Since when the provider has refused this client (0: it does not).
    refused_since: AtomicU64,
    /// When it last did.
    refused_last: AtomicU64,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What `/api-gateway/providers` reports per OIDC client.
#[derive(Debug, Serialize)]
pub struct ClientStatus {
    pub id: String,
    pub issuer: String,
    /// The discovery document has been read (endpoints known).
    pub discovered: bool,
    pub sessions: usize,
    /// Logins of the last ten minutes remembered to refuse a replayed
    /// callback.
    pub used_logins: usize,
    pub logins: u64,
    pub failed_logins: u64,
    /// Sessions confirmed with a refresh token.
    pub renewals: u64,
    /// Sessions ended because the provider no longer confirms them.
    pub ended_by_provider: u64,
    pub provider: jwks::ProviderStatus,
}

/// The JWT provider behind a client: its discovery document and keys
/// (registry key `oidc:<id>`), with the defaults of a `jwt_providers`
/// entry.
pub fn provider_spec(c: &OidcClient) -> JwtProvider {
    JwtProvider {
        id: c.id.clone(),
        tenant: c.tenant.clone(),
        issuer: c.issuer.clone(),
        audiences: vec![c.client_id.clone()],
        jwks_url: None,
        ca_bundle: c.ca_bundle.clone(),
        allow_private_addresses: c.allow_private_addresses,
        algorithms: c.algorithms.clone(),
        leeway_seconds: c.leeway_seconds,
        refresh_seconds: 3_600,
        min_refetch_seconds: 30,
        max_stale_seconds: 86_400,
        consumer_claim: "sub".into(),
        scope_claim: "scope".into(),
    }
}

/// The cookie keys from the cookie key file's bytes (read like a secret
/// file: no link, mode 0600 or 0400), or random per process. The bytes
/// themselves are no key: HKDF-SHA256 makes one for each use from them, the
/// session cookie's HMAC key here, and an AES-256-GCM key for every login
/// cookie ([`login_key`]).
fn cookie_keys(
    c: &OidcClient,
    rng: &SystemRandom,
) -> Result<(ring::hmac::Key, ring::hkdf::Prk), String> {
    let bytes = match &c.cookie_key_file {
        Some(path) => {
            let buf = super::outbound::read_private_file(path, MAX_KEY_FILE)?;
            if buf.len() < 32 {
                return Err(format!("{}: needs 32-{MAX_KEY_FILE} bytes", path.display()));
            }
            buf
        }
        None => {
            let mut k = zeroize::Zeroizing::new(vec![0u8; 32]);
            rng.fill(&mut k)
                .map_err(|_| "no random numbers".to_owned())?;
            k
        }
    };
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"ployrix-gateway oidc cookies")
        .extract(&bytes);
    let hmac = prk
        .expand(&[b"session cookie hmac-sha256 v2"], ring::hmac::HMAC_SHA256)
        .map_err(|_| "cookie key derivation failed".to_owned())?;
    Ok((hmac.into(), prk))
}

/// The key of one login cookie, made from its own random `salt`. Whoever
/// asks can have as many logins sealed as they like, so one key for all of
/// them would in time see a nonce twice.
fn login_key(prk: &ring::hkdf::Prk, salt: &[u8; LOGIN_SALT]) -> Option<LessSafeKey> {
    let info: [&[u8]; 2] = [b"login cookie aes-256-gcm v2", salt];
    let okm = prk.expand(&info, &aead::AES_256_GCM).ok()?;
    Some(LessSafeKey::new(UnboundKey::from(okm)))
}

/// Whether two texts are the same, in a time that says nothing about where
/// they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// What the route does with a request.
#[derive(Debug)]
pub enum Step {
    /// A session: the request goes on (the gateway's cookies removed).
    Pass(Session),
    /// The answer (a redirect to log in, the callback's redirect, a
    /// refusal).
    Respond(Response<Body>),
}

impl Client {
    /// Builds a client on its provider (reads `cookie_key_file`: the
    /// control path).
    pub fn new(c: &OidcClient, provider: Arc<Provider>, at: &str) -> Result<Self, ConfigError> {
        let err = |path: &str, message: String| ConfigError {
            path: format!("{at}.{path}"),
            message,
        };
        let rng = SystemRandom::new();
        let (key, login_keys) = cookie_keys(c, &rng).map_err(|e| err("cookie_key_file", e))?;
        let outbound = Outbound::new(c.ca_bundle.as_deref(), c.allow_private_addresses)
            .map_err(|e| err("ca_bundle", e))?;
        Ok(Self {
            id: c.id.as_str().into(),
            spec: c.clone(),
            rules: jwt::ClaimRules {
                groups_claim: Some(c.groups_claim.clone()),
                ..provider.rules.clone()
            },
            provider,
            outbound,
            secret: SecretFile::default(),
            key,
            login_keys,
            rng,
            sessions: Mutex::new(Sessions::new(
                c.max_sessions as usize,
                c.max_sessions_per_subject as usize,
            )),
            used: Mutex::new(Bounded::new(c.max_pending as usize)),
            cookie: format!("__Host-pgw_{}", c.id),
            login_cookie: format!("__Host-pgw_{}_login", c.id),
            logins: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            renewals: AtomicU64::new(0),
            ended: AtomicU64::new(0),
            warned: AtomicU64::new(0),
            told: Seldom::default(),
            told_refused: Seldom::default(),
            refused_since: AtomicU64::new(0),
            refused_last: AtomicU64::new(0),
        })
    }

    pub fn spec(&self) -> &OidcClient {
        &self.spec
    }

    pub fn provider(&self) -> &Arc<Provider> {
        &self.provider
    }

    pub fn tenant(&self) -> Option<&str> {
        self.spec.tenant.as_deref()
    }

    pub fn status(&self) -> ClientStatus {
        ClientStatus {
            id: self.id.to_string(),
            issuer: self.spec.issuer.clone(),
            discovered: self.provider.discovered().is_some(),
            sessions: self.sessions.lock().map_or(0, |s| s.map.len()),
            used_logins: self.used.lock().map_or(0, |s| s.map.len()),
            logins: self.logins.load(Relaxed),
            failed_logins: self.failures.load(Relaxed),
            renewals: self.renewals.load(Relaxed),
            ended_by_provider: self.ended.load(Relaxed),
            provider: self.provider.status(),
        }
    }

    fn random(&self) -> Option<[u8; 32]> {
        let mut b = [0u8; 32];
        self.rng.fill(&mut b).ok()?;
        Some(b)
    }

    fn tag(&self, kind: u8, id: &[u8; 32]) -> ring::hmac::Tag {
        let mut ctx = ring::hmac::Context::with_key(&self.key);
        ctx.update(&[kind, b'|']);
        ctx.update(self.id.as_bytes());
        ctx.update(b"|");
        ctx.update(id);
        ctx.sign()
    }

    /// `<id>.<tag>`, both base64url.
    fn seal(&self, kind: u8, id: &[u8; 32]) -> String {
        format!("{}.{}", B64.encode(id), B64.encode(self.tag(kind, id)))
    }

    /// The id of a cookie value whose tag verifies.
    fn open(&self, kind: u8, value: &str) -> Option<[u8; 32]> {
        let (id, tag) = value.split_once('.')?;
        if id.len() != 43 || tag.len() != 43 {
            return None;
        }
        let id: [u8; 32] = B64.decode(id).ok()?.try_into().ok()?;
        let tag = B64.decode(tag).ok()?;
        let mut msg = Vec::with_capacity(36 + self.id.len());
        msg.extend_from_slice(&[kind, b'|']);
        msg.extend_from_slice(self.id.as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&id);
        ring::hmac::verify(&self.key, &msg, &tag).ok()?;
        Some(id)
    }

    fn login_aad(&self) -> Vec<u8> {
        let mut aad = b"pgw-login|".to_vec();
        aad.extend_from_slice(self.id.as_bytes());
        aad
    }

    /// `base64url(salt || nonce || ciphertext || tag)` of the login; `None` when it
    /// is too long for a cookie.
    fn seal_login(&self, login: &Login) -> Option<String> {
        let mut buf = serde_json::to_vec(login).ok()?;
        if buf.len() > MAX_LOGIN_PLAIN {
            return None;
        }
        let mut salt = [0u8; LOGIN_SALT];
        let mut n = [0u8; NONCE_LEN];
        self.rng.fill(&mut salt).ok()?;
        self.rng.fill(&mut n).ok()?;
        login_key(&self.login_keys, &salt)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(n),
                Aad::from(self.login_aad()),
                &mut buf,
            )
            .ok()?;
        let mut out = Vec::with_capacity(LOGIN_SALT + NONCE_LEN + buf.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&n);
        out.extend_from_slice(&buf);
        Some(B64.encode(out))
    }

    /// The login a cookie value seals (authentic, this client's).
    fn open_login(&self, value: &str) -> Option<Login> {
        if value.len() > 4_096 {
            return None;
        }
        let raw = B64.decode(value).ok()?;
        let (salt, raw) = raw.split_first_chunk::<LOGIN_SALT>()?;
        if raw.len() < NONCE_LEN + aead::AES_256_GCM.tag_len() {
            return None;
        }
        let (n, sealed) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(n).ok()?;
        let mut sealed = sealed.to_vec();
        let key = login_key(&self.login_keys, salt)?;
        let plain = key
            .open_in_place(nonce, Aad::from(self.login_aad()), &mut sealed)
            .ok()?;
        serde_json::from_slice(plain).ok()
    }

    fn set_cookie(&self, name: &str, value: &str, max_age: u64) -> Option<HeaderValue> {
        HeaderValue::try_from(format!(
            "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        ))
        .ok()
    }

    /// Handles a request on an `oidc` route.
    pub async fn step<B>(self: &Arc<Self>, req: &mut Request<B>) -> Step {
        let path = req.uri().path();
        if path == self.spec.redirect_path {
            return Step::Respond(self.callback(req).await);
        }
        if path == self.spec.logout_path {
            return Step::Respond(self.logout(req));
        }
        let now = now_unix();
        let session = cookie(req, &self.cookie)
            .and_then(|v| self.open(b's', &v))
            .and_then(|id| Some((id, self.session(&id, now)?)));
        let session = match session {
            Some((id, s)) if s.check_at <= now => self.confirmed(id).await,
            other => other.map(|(_, s)| s),
        };
        if let Some(s) = session {
            strip_cookies(req, &[&self.cookie, &self.login_cookie]);
            return Step::Pass(s);
        }
        if req.method() != http::Method::GET && req.method() != http::Method::HEAD {
            return Step::Respond(status(StatusCode::UNAUTHORIZED));
        }
        Step::Respond(self.login(req).await)
    }

    fn session(&self, id: &[u8; 32], now: u64) -> Option<Session> {
        self.store().get(id, now)
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A session whose confirmation is due, once the provider has been
    /// asked. It goes on when the browser leaves: a refresh token may be
    /// good only once, and its successor must not get lost.
    async fn confirmed(self: &Arc<Self>, id: [u8; 32]) -> Option<Session> {
        let client = self.clone();
        tokio::spawn(async move { client.confirm(&id).await })
            .await
            .ok()
            .flatten()
    }

    async fn confirm(&self, id: &[u8; 32]) -> Option<Session> {
        let gate = self.session(id, now_unix())?.gate;
        let _one = gate.lock().await;
        // Another request may have been first, or the user logged out.
        let now = now_unix();
        let mut s = self.session(id, now)?;
        if s.check_at > now {
            return Some(s);
        }
        let why = match tokio::time::timeout(EXCHANGE_DEADLINE, self.renew(&s)).await {
            Ok(Renewal::Stands(next)) => {
                self.renewals.fetch_add(1, Relaxed);
                return self.store().update(id, &next).then_some(*next);
            }
            Ok(Renewal::Ended(why)) => {
                self.ended.fetch_add(1, Relaxed);
                self.store().remove(id);
                tracing::info!(client = %self.id, reason = why, "OIDC session ended");
                return None;
            }
            Ok(Renewal::Later(why)) => why,
            Err(_) => "token endpoint timed out",
        };
        if now.saturating_sub(self.warned.load(Relaxed)) >= RECHECK_SECONDS {
            self.warned.store(now, Relaxed);
            tracing::warn!(client = %self.id, reason = why, "OIDC sessions cannot be confirmed at the provider; they go on until it answers");
        }
        s.check_at = now.saturating_add(RECHECK_SECONDS);
        self.store().update(id, &s).then_some(s)
    }

    /// What a refused refresh means for the session (RFC 6749 §5.2).
    fn refusal(&self, error: &str, now: u64) -> Renewal {
        match error {
            // About the user or what they were given, not a mishap.
            "invalid_grant" | "access_denied" | "unauthorized_client" => {
                Renewal::Ended("the provider no longer confirms it")
            }
            "invalid_client" => match self.refused_since.load(Relaxed) {
                since if since > 0 && now.saturating_sub(since) >= REFUSED_SECONDS => {
                    Renewal::Ended("the provider no longer knows the gateway")
                }
                _ => Renewal::Later("the token endpoint refused the client secret"),
            },
            _ => Renewal::Later("the token endpoint refused the refresh"),
        }
    }

    /// Notes whether the token endpoint takes this client's credentials.
    fn known_to_provider(&self, known: bool, now: u64) {
        if known {
            self.refused_since.store(0, Relaxed);
        } else {
            // One long ago, with nobody there since, does not count.
            let last = self.refused_last.swap(now, Relaxed);
            if self.refused_since.load(Relaxed) == 0 || now.saturating_sub(last) >= REFUSED_SECONDS
            {
                self.refused_since.store(now.max(1), Relaxed);
            }
        }
    }

    /// Asks the provider for new tokens with the session's refresh token.
    async fn renew(&self, s: &Session) -> Renewal {
        let Some(refresh) = s.tokens.refresh.as_deref() else {
            return Renewal::Later("no refresh token");
        };
        let pairs = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
        let answer = match self.token_call(&pairs).await {
            Ok(a) => a,
            Err(TokenError::Refused(e)) => return self.refusal(&e, now_unix()),
            Err(TokenError::Unavailable(why)) => return Renewal::Later(why),
        };
        let mut next = s.clone();
        next.check_at = answer.check_at(now_unix());
        next.tokens = Arc::new(Tokens::new(
            answer
                .refresh_token
                .as_deref()
                .or(s.tokens.refresh.as_deref()),
            answer.id_token.as_deref().or(s.tokens.id_token.as_deref()),
        ));
        let Some(id_token) = answer.id_token.as_deref() else {
            return Renewal::Stands(Box::new(next));
        };
        let claims = match self.verify(id_token).await {
            Ok(c) => c,
            Err(IdTokenError::NoKeys) => {
                // The new refresh token is kept; the claims are read with
                // the next one.
                next.check_at = now_unix().saturating_add(RECHECK_SECONDS);
                return Renewal::Stands(Box::new(next));
            }
            Err(IdTokenError::Bad(why)) => return Renewal::Ended(why),
        };
        // OpenID Connect Core §12.2.
        if claims.subject.as_deref() != Some(&*s.subject) {
            return Renewal::Ended("the new ID token is another user's");
        }
        if claims.nonce.as_deref().is_some_and(|n| n != &*s.nonce) {
            return Renewal::Ended("the new ID token is another login's");
        }
        if claims.groups.is_none() && !s.groups.is_empty() {
            // Out of every group, or a token without them: a new login
            // tells.
            return Renewal::Ended("the new ID token names no groups");
        }
        if claims.email.is_some() {
            next.email = email_of(&claims);
        }
        next.groups = claims.groups.unwrap_or_default().into();
        Renewal::Stands(Box::new(next))
    }

    async fn discovered(&self) -> Option<Arc<jwks::Discovered>> {
        if let Some(d) = self.provider.discovered() {
            return Some(d);
        }
        // The first fetch may still be running (or failed): one more try,
        // bounded by the provider's request wait.
        let _ = self.provider.keys_for(None).await;
        self.provider.discovered()
    }

    /// Sends the browser to the provider.
    async fn login<B>(&self, req: &Request<B>) -> Response<Body> {
        let Some(d) = self.discovered().await else {
            return unavailable();
        };
        let Some(auth) = d.authorization_endpoint.as_deref() else {
            return unavailable();
        };
        let Some(authority) = authority(req) else {
            return status(StatusCode::BAD_REQUEST);
        };
        let (Some(state), Some(nonce), Some(verifier)) =
            (self.random(), self.random(), self.random())
        else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let verifier = B64.encode(verifier);
        let challenge = B64.encode(ring::digest::digest(
            &ring::digest::SHA256,
            verifier.as_bytes(),
        ));
        let nonce = B64.encode(nonce);
        let redirect_uri = format!("https://{authority}{}", self.spec.redirect_path);
        let return_to = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .filter(|p| safe_return(p))
            .unwrap_or("/")
            .to_owned();
        let state_text = B64.encode(state);
        let scope = self.spec.scopes.join(" ");
        let query: Vec<String> = [
            ("response_type", "code"),
            ("client_id", self.spec.client_id.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", state_text.as_str()),
            ("nonce", nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={}", form_encode(v)))
        .collect();
        let sep = if auth.contains('?') { '&' } else { '?' };
        let Ok(location) = HeaderValue::try_from(format!("{auth}{sep}{}", query.join("&"))) else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let mut login = Login {
            exp: now_unix().saturating_add(LOGIN_TTL.as_secs()),
            state: state_text,
            verifier,
            nonce,
            return_to,
            redirect_uri,
        };
        // A return path too long for the cookie becomes "/".
        let sealed = self.seal_login(&login).or_else(|| {
            login.return_to = "/".into();
            self.seal_login(&login)
        });
        let Some(c) =
            sealed.and_then(|v| self.set_cookie(&self.login_cookie, &v, LOGIN_TTL.as_secs()))
        else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let mut r = redirect(location);
        r.headers_mut().append(header::SET_COOKIE, c);
        r
    }

    fn fail(&self, code: StatusCode, why: &str) -> Response<Body> {
        self.failures.fetch_add(1, Relaxed);
        self.told_refused.say(|not_logged| {
            tracing::info!(client = %self.id, reason = why, not_logged, "OIDC login refused");
        });
        let mut r = status(code);
        if let Some(c) = self.set_cookie(&self.login_cookie, "", 0) {
            r.headers_mut().append(header::SET_COOKIE, c);
        }
        r
    }

    /// The provider's answer: code → tokens → session.
    async fn callback<B>(&self, req: &Request<B>) -> Response<Body> {
        if req.method() != http::Method::GET {
            return status(StatusCode::METHOD_NOT_ALLOWED);
        }
        let q = query_pairs(req.uri().query().unwrap_or(""));
        let get = |name: &str| q.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        if get("error").is_some() {
            return self.fail(StatusCode::UNAUTHORIZED, "the provider answered an error");
        }
        let (Some(code), Some(state)) = (get("code"), get("state")) else {
            return self.fail(StatusCode::BAD_REQUEST, "no code or state");
        };
        // The state must be the one this browser was given, in a login
        // this gateway sealed, unexpired and not used before.
        let Some(login) = cookie(req, &self.login_cookie).and_then(|v| self.open_login(&v)) else {
            return self.fail(StatusCode::BAD_REQUEST, "no login cookie");
        };
        let now = now_unix();
        if login.exp <= now {
            return self.fail(StatusCode::BAD_REQUEST, "expired login");
        }
        if !same(state, &login.state) {
            return self.fail(
                StatusCode::BAD_REQUEST,
                "state does not match the login cookie",
            );
        }
        let Some(used_key) = B64
            .decode(&login.state)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            return self.fail(StatusCode::BAD_REQUEST, "malformed login");
        };
        {
            let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
            if used.map.get(&used_key).is_some_and(|exp| *exp > now) {
                drop(used);
                return self.fail(StatusCode::BAD_REQUEST, "used login");
            }
            // Used from now on, whatever the exchange answers.
            used.insert(used_key, login.exp, |exp| *exp <= now);
        }
        let session =
            match tokio::time::timeout(EXCHANGE_DEADLINE, self.exchange(code, &login)).await {
                Ok(Ok(s)) => s,
                Ok(Err(why)) => return self.fail(StatusCode::UNAUTHORIZED, why),
                Err(_) => {
                    return self.fail(StatusCode::GATEWAY_TIMEOUT, "token endpoint timed out");
                }
            };
        let Some(id) = self.random() else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let stored = self.store().insert(id, session, now_unix());
        if stored.is_err() {
            self.told.say(|not_logged| {
                tracing::warn!(client = %self.id, max = self.spec.max_sessions, not_logged, "OIDC session store full of live sessions; login refused");
            });
            let mut r = self.fail(StatusCode::SERVICE_UNAVAILABLE, "session store full");
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return r;
        }
        self.logins.fetch_add(1, Relaxed);
        let Ok(location) = HeaderValue::try_from(login.return_to) else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let mut r = redirect(location);
        let h = r.headers_mut();
        if let Some(c) = self.set_cookie(
            &self.cookie,
            &self.seal(b's', &id),
            self.spec.session_seconds.into(),
        ) {
            h.append(header::SET_COOKIE, c);
        }
        if let Some(c) = self.set_cookie(&self.login_cookie, "", 0) {
            h.append(header::SET_COOKIE, c);
        }
        r
    }

    /// Asks the token endpoint. Errors are fixed reasons (never a token or
    /// the provider's text, but an OAuth error code).
    async fn token_call(&self, grant: &[(&str, &str)]) -> Result<TokenAnswer, TokenError> {
        use TokenError::Unavailable;
        let d = self
            .discovered()
            .await
            .ok_or(Unavailable("provider not discovered"))?;
        let endpoint = d
            .token_endpoint
            .as_deref()
            .ok_or(Unavailable("no token endpoint"))?;
        let target = Target::parse(endpoint).map_err(|_| Unavailable("bad token endpoint"))?;
        let mut headers = vec![
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            ),
            (header::ACCEPT, HeaderValue::from_static("application/json")),
        ];
        let secret = match &self.spec.client_secret_file {
            Some(f) => Some(self.secret.get(f).await.map_err(|e| {
                self.told.say(|not_logged| {
                    tracing::warn!(client = %self.id, error = %e, not_logged, "OIDC client secret unreadable");
                });
                Unavailable("client secret unreadable")
            })?),
            None => None,
        };
        let mut pairs = grant.to_vec();
        match (&secret, self.spec.client_auth) {
            (Some(s), ClientAuth::Basic) => headers.push((
                header::AUTHORIZATION,
                client_basic(&self.spec.client_id, s)
                    .map_err(|_| Unavailable("bad client credentials"))?,
            )),
            (Some(s), ClientAuth::Post) => {
                pairs.push(("client_id", &self.spec.client_id));
                pairs.push(("client_secret", s));
            }
            (None, _) => pairs.push(("client_id", &self.spec.client_id)),
        }
        let req = OutRequest {
            method: http::Method::POST,
            target: &target,
            headers,
            body: Some(form(&pairs)),
            max_body: MAX_TOKEN_ANSWER,
        };
        let (status, body) = self.outbound.send(&req).await.map_err(|e| {
            tracing::debug!(client = %self.id, error = %e, "OIDC token endpoint unreachable");
            Unavailable("token endpoint unreachable")
        })?;
        if status == StatusCode::OK {
            self.known_to_provider(true, now_unix());
            return serde_json::from_slice(&body)
                .map_err(|_| Unavailable("unreadable token answer"));
        }
        if !status.is_client_error() {
            return Err(Unavailable("the token endpoint failed"));
        }
        let error = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| Some(v.get("error")?.as_str()?.to_owned()))
            .unwrap_or_default();
        // Some providers say `unauthorized_client` of a wrong secret, with
        // the status of a failed authentication.
        let secret_refused = error == "invalid_client"
            || status == StatusCode::UNAUTHORIZED && error == "unauthorized_client";
        if secret_refused {
            self.known_to_provider(false, now_unix());
            return Err(TokenError::Refused("invalid_client".into()));
        }
        if error == "invalid_grant" {
            // Said of a grant after the client was recognised; other
            // refusals (too many requests) may come before that.
            self.known_to_provider(true, now_unix());
        }
        Err(TokenError::Refused(error))
    }

    /// The claims of an ID token of this client: signature, issuer,
    /// audience, times and `azp`.
    async fn verify(&self, id_token: &str) -> Result<jwt::Verified, IdTokenError> {
        use IdTokenError::Bad;
        let parsed = jwt::parse_up_to(id_token, &self.provider.algorithms, MAX_ID_TOKEN)
            .map_err(|_| Bad("bad ID token"))?;
        let jwks::Keys::Ready(set) = self.provider.keys_for(parsed.kid.as_deref()).await else {
            return Err(IdTokenError::NoKeys);
        };
        if !set
            .candidates(parsed.kid.as_deref(), parsed.alg)
            .iter()
            .any(|k| k.verify(parsed.alg, parsed.signing_input, &parsed.signature))
        {
            return Err(Bad("ID token signature"));
        }
        let claims = parsed
            .claims(&self.rules, now_unix())
            .map_err(|_| Bad("ID token claims"))?;
        // OpenID Connect Core §3.1.3.7: with several audiences `azp` is
        // needed, and when present it must be this client.
        if claims.audiences > 1 && claims.azp.is_none() {
            return Err(Bad("ID token for several audiences without azp"));
        }
        if claims
            .azp
            .as_deref()
            .is_some_and(|azp| azp != self.spec.client_id)
        {
            return Err(Bad("ID token azp is another client"));
        }
        Ok(claims)
    }

    /// Exchanges the code and verifies the ID token. The error is a fixed
    /// reason.
    async fn exchange(&self, code: &str, p: &Login) -> Result<Session, &'static str> {
        let answer = self
            .token_call(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &p.redirect_uri),
                ("code_verifier", &p.verifier),
            ])
            .await
            .map_err(|e| match e {
                TokenError::Refused(_) => "the token endpoint refused the code",
                TokenError::Unavailable(why) => why,
            })?;
        let id_token = answer.id_token.as_deref().ok_or("no ID token")?;
        let claims = self.verify(id_token).await.map_err(|e| match e {
            IdTokenError::NoKeys => "provider keys unavailable",
            IdTokenError::Bad(why) => why,
        })?;
        if claims.nonce.as_deref() != Some(p.nonce.as_str()) {
            return Err("ID token nonce");
        }
        let email = email_of(&claims);
        let subject = claims
            .subject
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or("ID token without subject")?;
        let now = now_unix();
        let tokens = Tokens::new(answer.refresh_token.as_deref(), Some(id_token));
        Ok(Session {
            subject: subject.into(),
            email,
            groups: claims.groups.unwrap_or_default().into(),
            expires: now.saturating_add(self.spec.session_seconds.into()),
            check_at: tokens
                .refresh
                .as_ref()
                .map_or(u64::MAX, |_| answer.check_at(now)),
            nonce: p.nonce.as_str().into(),
            tokens: Arc::new(tokens),
            gate: Arc::default(),
        })
    }

    /// Where a logout goes on: the provider ends its own session too
    /// (OpenID Connect RP-Initiated Logout), or else the next visit would
    /// log the same user in unasked. `None` when it has no such endpoint,
    /// `provider_logout` is off, or a script asked, which cannot follow a
    /// redirect to another site.
    fn provider_logout<B>(&self, req: &Request<B>, ended: Option<&Session>) -> Option<HeaderValue> {
        let page = req
            .headers()
            .get("sec-fetch-mode")
            .is_none_or(|m| m.as_bytes() == b"navigate");
        if !self.spec.provider_logout || !page {
            return None;
        }
        let d = self.provider.discovered()?;
        let endpoint = d.end_session_endpoint.as_deref()?;
        let mut query = vec![format!("client_id={}", form_encode(&self.spec.client_id))];
        if let Some(t) = ended.and_then(|s| s.tokens.id_token.as_deref()) {
            query.push(format!("id_token_hint={}", form_encode(t)));
        }
        if let (Some(path), Some(host)) = (&self.spec.post_logout_path, authority(req)) {
            let back = format!("https://{host}{path}");
            query.push(format!("post_logout_redirect_uri={}", form_encode(&back)));
        }
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        HeaderValue::try_from(format!("{endpoint}{sep}{}", query.join("&"))).ok()
    }

    /// Ends the session: POST from the site itself only, so another site
    /// cannot log the user out with a link, an image or a form.
    fn logout<B>(&self, req: &Request<B>) -> Response<Body> {
        if req.method() != http::Method::POST {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
            return r;
        }
        if !same_origin(req) {
            return status(StatusCode::FORBIDDEN);
        }
        let ended = cookie(req, &self.cookie)
            .and_then(|v| self.open(b's', &v))
            .and_then(|id| self.store().remove(&id));
        let to = self
            .provider_logout(req, ended.as_ref())
            .or_else(|| HeaderValue::try_from(self.spec.post_logout_path.as_deref()?).ok())
            .unwrap_or(HeaderValue::from_static("/"));
        let mut r = redirect(to);
        *r.status_mut() = StatusCode::SEE_OTHER;
        if let Some(c) = self.set_cookie(&self.cookie, "", 0) {
            r.headers_mut().append(header::SET_COOKIE, c);
        }
        r
    }

    /// (sessions, used logins remembered) — tests and the footprint.
    pub fn counts(&self) -> (usize, usize) {
        (
            self.sessions.lock().map_or(0, |s| s.map.len()),
            self.used.lock().map_or(0, |s| s.map.len()),
        )
    }
}

/// What became of a session that was due.
enum Renewal {
    Stands(Box<Session>),
    Ended(&'static str),
    /// The provider could not say.
    Later(&'static str),
}

/// The parts of a token endpoint's answer used here.
#[derive(Deserialize)]
struct TokenAnswer {
    id_token: Option<String>,
    refresh_token: Option<String>,
    /// Seconds; some providers send it as text.
    #[serde(default)]
    expires_in: serde_json::Value,
}

impl TokenAnswer {
    /// When the session is due again: as the access token runs out.
    fn check_at(&self, now: u64) -> u64 {
        let seconds = match &self.expires_in {
            serde_json::Value::String(s) => s.parse().ok(),
            v => v.as_u64(),
        };
        let seconds = seconds.unwrap_or(MAX_CHECK_SECONDS);
        now.saturating_add(seconds.clamp(1, MAX_CHECK_SECONDS))
    }
}

enum TokenError {
    /// The provider said no, with this OAuth error code.
    Refused(String),
    Unavailable(&'static str),
}

enum IdTokenError {
    NoKeys,
    Bad(&'static str),
}

/// An address the provider has not verified could be anyone's.
fn email_of(claims: &jwt::Verified) -> Option<Arc<str>> {
    claims
        .email
        .as_deref()
        .filter(|_| claims.email_verified)
        .map(Into::into)
}

/// The groups for a header: separated by commas; `%`, commas and what is
/// not printable ASCII in a name are percent-encoded, so that one name
/// never reads as two. Names that no longer fit 8 KiB are left out.
pub fn groups_header(groups: &[String]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for g in groups {
        let from = out.len();
        if from > 0 {
            out.push(',');
        }
        for b in g.bytes() {
            if (b' '..0x7f).contains(&b) && b != b'%' && b != b',' {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
        }
        if out.len() > 8_192 {
            out.truncate(from);
            break;
        }
    }
    out
}

fn redirect(location: HeaderValue) -> Response<Body> {
    let mut r = Response::new(empty());
    *r.status_mut() = StatusCode::FOUND;
    let h = r.headers_mut();
    h.insert(header::LOCATION, location);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn unavailable() -> Response<Body> {
    let mut r = status(StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    r
}

/// Where the browser may be sent back to: a path on this host (one
/// leading `/`, no `//` or `/\` that a browser reads as another host),
/// with its query.
pub fn safe_return(p: &str) -> bool {
    let path = p.split('?').next().unwrap_or("");
    is_local_path(path) && p.len() <= 2_048 && p.bytes().all(|b| b.is_ascii_graphic())
}

/// The request comes from a page of its own origin: `Origin` is
/// `https://<host[:port]>` of the request, or, when a browser sent no
/// `Origin`, `Sec-Fetch-Site` is `same-origin`. Neither: refused.
fn same_origin<B>(req: &Request<B>) -> bool {
    let h = req.headers();
    if let Some(origin) = h.get(header::ORIGIN) {
        return authority(req)
            .is_some_and(|a| origin.as_bytes() == format!("https://{a}").as_bytes());
    }
    h.get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"same-origin")
}

/// The request's `host[:port]` as the browser used it (validated).
fn authority<B>(req: &Request<B>) -> Option<String> {
    let host = crate::host::request_host(req).ok()?;
    let raw = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })?;
    let port = raw
        .rsplit_once(':')
        .filter(|(h, p)| {
            !h.ends_with(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
        })
        .map(|(_, p)| p)
        .filter(|p| *p != "443" && !raw.ends_with(']'));
    Some(match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// The value of cookie `name` (the first one).
fn cookie<B>(req: &Request<B>, name: &str) -> Option<String> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

/// Removes the gateway's cookies; others stay, in one `Cookie` header.
fn strip_cookies<B>(req: &mut Request<B>, names: &[&str]) {
    let kept: Vec<String> = req
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .filter(|c| {
            !names
                .iter()
                .any(|n| c.split_once('=').map_or(*c, |(k, _)| k) == *n)
        })
        .map(str::to_owned)
        .collect();
    let h = req.headers_mut();
    h.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::try_from(kept.join("; "))
    {
        h.insert(header::COOKIE, v);
    }
}

/// `application/x-www-form-urlencoded` pairs of a query (at most 32).
fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .take(32)
        .filter_map(|p| p.split_once('='))
        .filter_map(|(k, v)| Some((form_decode(k)?, form_decode(v)?)))
        .collect()
}

pub(crate) fn form_decode(s: &str) -> Option<String> {
    if s.len() > 4_096 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        let spec: OidcClient = serde_json::from_value(serde_json::json!({
            "id": "web", "issuer": "https://idp.test", "client_id": "gw"
        }))
        .unwrap();
        let provider = Arc::new(Provider::new(&provider_spec(&spec), "p").unwrap());
        Client::new(&spec, provider, "c").unwrap()
    }

    #[test]
    fn a_refused_refresh_ends_the_session_unless_the_provider_may_mean_something_else() {
        let c = client();
        let ends = |e: &str, now| matches!(c.refusal(e, now), Renewal::Ended(_));
        for e in ["invalid_grant", "access_denied", "unauthorized_client"] {
            assert!(ends(e, 1_000), "{e}");
        }
        for e in [
            "",
            "temporarily_unavailable",
            "invalid_request",
            "slow_down",
        ] {
            assert!(!ends(e, 1_000_000), "{e}");
        }
        // A secret being changed gets some time, one that stays wrong none.
        let e = "invalid_client";
        assert!(!ends(e, 1_000));
        c.known_to_provider(false, 1_000);
        c.known_to_provider(false, 1_600);
        assert!(!ends(e, 1_000 + REFUSED_SECONDS - 1));
        assert!(ends(e, 1_000 + REFUSED_SECONDS));
        c.known_to_provider(true, 1_700);
        c.known_to_provider(false, 1_800);
        assert!(!ends(e, 1_000 + REFUSED_SECONDS));
        // Nobody asked for days: the time begins with the next refusal.
        let later = 1_800 + 100 * REFUSED_SECONDS;
        c.known_to_provider(false, later);
        assert!(!ends(e, later));
        c.known_to_provider(false, later + REFUSED_SECONDS - 1);
        assert!(!ends(e, later + REFUSED_SECONDS - 1));
        assert!(ends(e, later + REFUSED_SECONDS));
    }

    #[test]
    fn cookies_verify_only_untampered_and_of_their_kind() {
        let c = client();
        let id = [7u8; 32];
        let v = c.seal(b's', &id);
        assert_eq!(c.open(b's', &v), Some(id));
        assert_eq!(c.open(b'p', &v), None, "a login cookie is no session");
        let mut bad = v.clone().into_bytes();
        bad[3] ^= 1;
        assert_eq!(c.open(b's', &String::from_utf8(bad).unwrap()), None);
        let (id_part, _) = v.split_once('.').unwrap();
        assert_eq!(c.open(b's', &format!("{id_part}.{}", "A".repeat(43))), None);
        assert_eq!(c.open(b's', "x.y"), None);
        // Another gateway (another key) does not accept it.
        assert_eq!(client().open(b's', &v), None);
        let set = c.set_cookie(&c.cookie, &v, 60).unwrap();
        let s = set.to_str().unwrap();
        assert!(s.starts_with("__Host-pgw_web="));
        for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=60"] {
            assert!(s.contains(flag), "{s}");
        }
    }

    #[test]
    fn login_cookies_are_sealed_for_this_client_only() {
        let c = client();
        let login = Login {
            exp: 10,
            state: "st".into(),
            verifier: "v".into(),
            nonce: "n".into(),
            return_to: "/x".into(),
            redirect_uri: "https://app.test/cb".into(),
        };
        let v = c.seal_login(&login).expect("sealed");
        let opened = c.open_login(&v).expect("opens");
        assert_eq!((opened.exp, opened.return_to.as_str()), (10, "/x"));
        // Two seals of the same login differ (random nonce).
        assert_ne!(v, c.seal_login(&login).expect("sealed"));
        let mut bad = v.clone().into_bytes();
        bad[20] = if bad[20] == b'A' { b'B' } else { b'A' };
        assert!(c.open_login(&String::from_utf8(bad).unwrap()).is_none());
        assert!(client().open_login(&v).is_none(), "another key");
        assert!(c.open_login("").is_none() && c.open_login("!!").is_none());
        let long = Login {
            return_to: format!("/{}", "a".repeat(3_000)),
            ..login
        };
        assert!(c.seal_login(&long).is_none(), "too long for a cookie");
        // The longest that is sealed stays below what browsers keep, the
        // longest name included.
        let empty = serde_json::to_vec(&Login {
            return_to: String::new(),
            ..long
        })
        .expect("json")
        .len();
        let longest = Login {
            return_to: "a".repeat(MAX_LOGIN_PLAIN - empty),
            exp: 10,
            state: "st".into(),
            verifier: "v".into(),
            nonce: "n".into(),
            redirect_uri: "https://app.test/cb".into(),
        };
        let v = c.seal_login(&longest).expect("just fits");
        assert!(c.open_login(&v).is_some());
        let name = format!("__Host-pgw_{}_login", "i".repeat(64));
        assert!(name.len() + 1 + v.len() <= 4_096, "{}", v.len());
    }

    /// Every use has a key of its own, and none is the file's bytes.
    #[test]
    fn cookie_keys_are_derived_for_each_use() {
        let (hmac, prk) = cookie_keys(&client().spec, &SystemRandom::new()).expect("keys");
        let seal = |salt: &[u8; LOGIN_SALT]| {
            let mut b = b"text".to_vec();
            login_key(&prk, salt)
                .expect("key")
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key([0; NONCE_LEN]),
                    Aad::empty(),
                    &mut b,
                )
                .expect("sealed");
            b
        };
        assert_eq!(seal(&[1; LOGIN_SALT]), seal(&[1; LOGIN_SALT]));
        assert_ne!(seal(&[1; LOGIN_SALT]), seal(&[2; LOGIN_SALT]));
        assert_eq!(hmac.algorithm(), ring::hmac::HMAC_SHA256);
        assert!(same("abc", "abc") && same("", ""));
        assert!(!same("abc", "abd") && !same("abc", "ab") && !same("", "a"));
    }

    #[test]
    fn sessions_cap_each_subject_and_never_evict_others() {
        let s = |sub: &str, expires: u64| Session {
            subject: sub.into(),
            email: None,
            groups: Arc::default(),
            expires,
            check_at: u64::MAX,
            nonce: "n".into(),
            tokens: Arc::default(),
            gate: Arc::default(),
        };
        let mut m = Sessions::new(4, 2);
        m.insert([1; 32], s("a", 100), 0).unwrap();
        m.insert([2; 32], s("a", 100), 0).unwrap();
        m.insert([3; 32], s("a", 100), 0).unwrap();
        assert!(m.get(&[1; 32], 0).is_none(), "a's oldest");
        assert!(m.get(&[2; 32], 0).is_some() && m.get(&[3; 32], 0).is_some());
        m.insert([4; 32], s("b", 100), 0).unwrap();
        m.insert([5; 32], s("c", 10), 0).unwrap();
        assert_eq!(m.insert([6; 32], s("d", 100), 0), Err(()), "full of live");
        assert_eq!(m.map.len(), 4);
        // Once c's session expired, d fits.
        m.insert([6; 32], s("d", 100), 20).unwrap();
        assert!(m.get(&[5; 32], 20).is_none() && m.get(&[4; 32], 20).is_some());
        m.remove(&[2; 32]);
        m.remove(&[3; 32]);
        assert!(!m.by_subject.contains_key("a"));
    }

    #[test]
    fn group_names_stay_apart_in_a_header() {
        let of = |g: &[&str]| groups_header(&g.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>());
        assert_eq!(of(&["/staff", "Web Admins"]), "/staff,Web Admins");
        assert_eq!(
            of(&["a,admins", "50%", "\u{e7}", "x\r\ny"]),
            "a%2Cadmins,50%25,%C3%A7,x%0D%0Ay"
        );
        assert_eq!(of(&[]), "");
        let long = "g".repeat(250);
        let many = of(&vec![long.as_str(); 100]);
        assert_eq!(many.len(), 32 * 251 - 1, "whole names only");
    }

    #[test]
    fn a_session_is_due_when_the_access_token_runs_out() {
        let at = |v: serde_json::Value| {
            serde_json::from_value::<TokenAnswer>(v)
                .expect("answer")
                .check_at(100)
        };
        assert_eq!(at(serde_json::json!({"expires_in": 300})), 400);
        assert_eq!(at(serde_json::json!({"expires_in": "300"})), 400);
        assert_eq!(at(serde_json::json!({"expires_in": 86_400})), 3_700);
        assert_eq!(at(serde_json::json!({"expires_in": 0})), 101);
        for odd in [serde_json::json!({}), serde_json::json!({"expires_in": -5})] {
            assert_eq!(at(odd), 3_700);
        }
    }

    #[test]
    fn return_paths_stay_on_the_host() {
        for ok in ["/", "/app?x=1", "/a/b"] {
            assert!(safe_return(ok), "{ok}");
        }
        for bad in [
            "//evil.test/",
            "/\\evil.test",
            "https://evil.test/",
            "evil",
            "",
            "/a b",
            "/a#x",
        ] {
            assert!(!safe_return(bad), "{bad}");
        }
    }

    #[test]
    fn bounded_maps_drop_expired_then_oldest() {
        let mut m: Bounded<u32> = Bounded::new(3);
        for i in 0..3u8 {
            m.insert([i; 32], u32::from(i), |_| false);
        }
        m.insert([9; 32], 9, |v| *v == 1);
        assert!(!m.map.contains_key(&[1; 32]), "expired first");
        assert!(m.map.contains_key(&[0; 32]));
        m.insert([10; 32], 10, |_| false);
        assert!(!m.map.contains_key(&[0; 32]), "then the oldest");
        assert_eq!(m.map.len(), 3);
        for i in 0..100u8 {
            m.insert([i; 32], 0, |_| false);
        }
        assert!(m.map.len() <= 3 && m.order.len() <= 7);
    }

    #[test]
    fn cookies_and_queries_are_read_strictly() {
        let mut req = Request::get("/x")
            .header(header::COOKIE, "a=1; __Host-pgw_web=v.t")
            .header(header::COOKIE, "b=2")
            .body(())
            .unwrap();
        assert_eq!(cookie(&req, "__Host-pgw_web").as_deref(), Some("v.t"));
        strip_cookies(&mut req, &["__Host-pgw_web"]);
        assert_eq!(req.headers()[header::COOKIE], "a=1; b=2");
        let q = query_pairs("code=a%2Fb+c&state=xyz&bad=%zz");
        assert_eq!(
            q,
            [
                ("code".into(), "a/b c".into()),
                ("state".into(), "xyz".into())
            ]
        );
    }
}
