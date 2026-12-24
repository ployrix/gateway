//! The API Gateway module's part of the document: consumers with their API
//! keys and JWT subjects, the JWT issuers whose tokens are accepted, and
//! the two route middlewares (`api_key`, `jwt`) that use them.
//!
//! No secret is ever in the document: an API key is stored as the SHA-256
//! of the whole key (`sha256:<hex>`), and keys are 256-bit random values,
//! so the digest is not worth guessing against. JWT providers name a
//! public JWKS URL; HMAC (shared-secret) algorithms are not offered at all.
//! See `docs/adr/G0011-api-gateway.md`.

use crate::{LdapDirectory, Middlewares, RouteAction, Validator, is_valid_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

/// What every API key starts with (so leaked keys are easy to scan for).
pub const API_KEY_PREFIX: &str = "pgk_";
/// Hex characters of a key id (8 random bytes).
pub const API_KEY_ID_LEN: usize = 16;
/// Hex characters of a key's secret part (32 random bytes).
pub const API_KEY_SECRET_LEN: usize = 64;
/// The whole key: `pgk_<id>_<secret>`.
pub const API_KEY_LEN: usize = API_KEY_PREFIX.len() + API_KEY_ID_LEN + 1 + API_KEY_SECRET_LEN;
/// How a stored key digest starts.
pub const API_KEY_HASH_PREFIX: &str = "sha256:";

pub const MAX_CONSUMERS: usize = 10_000;
pub const MAX_KEYS_PER_CONSUMER: usize = 16;
pub const MAX_SUBJECTS_PER_CONSUMER: usize = 16;
pub const MAX_TAGS: usize = 16;
pub const MAX_SCOPES: usize = 32;
pub const MAX_SCOPE_LEN: usize = 128;
pub const MAX_JWT_PROVIDERS: usize = 16;
pub const MAX_AUDIENCES: usize = 16;
pub const MAX_URL_LEN: usize = 2_048;
/// Longest accepted clock skew for `exp`, `nbf` and `iat`.
pub const MAX_LEEWAY_SECONDS: u32 = 300;
pub const MAX_INTROSPECTION_PROVIDERS: usize = 16;
pub const MAX_OIDC_CLIENTS: usize = 16;
/// Groups one route lists.
pub const MAX_ROUTE_GROUPS: usize = 64;
/// Largest limit of one quota window.
pub const MAX_QUOTA: u64 = 1_000_000_000_000;

/// `pgk_<id>_<secret>` → (id, secret), or `None` for anything that is not
/// exactly that shape (lower-case hex only).
pub fn split_api_key(key: &str) -> Option<(&str, &str)> {
    if key.len() != API_KEY_LEN {
        return None;
    }
    let rest = key.strip_prefix(API_KEY_PREFIX)?;
    let (id, secret) = rest.split_at_checked(API_KEY_ID_LEN)?;
    let secret = secret.strip_prefix('_')?;
    (is_lower_hex(id, API_KEY_ID_LEN) && is_lower_hex(secret, API_KEY_SECRET_LEN))
        .then_some((id, secret))
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A key id as the document stores it.
pub fn is_api_key_id(s: &str) -> bool {
    is_lower_hex(s, API_KEY_ID_LEN)
}

/// The 32-byte digest of a stored `sha256:<hex>` hash.
pub fn parse_api_key_hash(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix(API_KEY_HASH_PREFIX)?;
    if !is_lower_hex(hex, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let v = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        };
        out[i] = (v(pair[0]) << 4) | v(pair[1]);
    }
    Some(out)
}

/// A scope token (RFC 6749 §3.3): printable ASCII without space, `"` or
/// `\`.
pub fn is_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SCOPE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// The top-level `api_gateway` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiGatewaySettings {
    /// Who calls the APIs: applications, partners, services.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<Consumer>,
    /// Issuers whose JWTs routes with `middlewares.jwt` accept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwt_providers: Vec<JwtProvider>,
    /// OAuth 2.0 authorization servers asked whether an opaque token is
    /// active (RFC 7662), for routes with `middlewares.introspection`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub introspection_providers: Vec<IntrospectionProvider>,
    /// OpenID Connect clients for browser logins (`middlewares.oidc`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oidc_clients: Vec<OidcClient>,
    /// LDAP directories (Active Directory, OpenLDAP) that check a name and
    /// a password, for routes with `middlewares.ldap`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ldap_directories: Vec<LdapDirectory>,
    /// Usage and error analytics kept in memory.
    #[serde(default, skip_serializing_if = "AnalyticsSettings::is_default")]
    pub analytics: AnalyticsSettings,
    /// How quota counters are kept.
    #[serde(default, skip_serializing_if = "QuotaSettings::is_default")]
    pub quotas: QuotaSettings,
}

/// Requests allowed per calendar window (UTC): the current minute, hour,
/// day and month. Unset windows are unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Quota {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_minute: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_hour: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_day: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_month: Option<u64>,
}

impl Quota {
    /// Limits in window order: minute, hour, day, month.
    pub fn limits(&self) -> [Option<u64>; 4] {
        [self.per_minute, self.per_hour, self.per_day, self.per_month]
    }

    pub fn is_empty(&self) -> bool {
        self.limits().iter().all(Option::is_none)
    }
}

/// `api_gateway.analytics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AnalyticsSettings {
    /// Distinct consumers tracked; later ones are counted as `_other`
    /// (10-10000).
    #[serde(default = "default_analytics_consumers")]
    pub max_consumers: u32,
    /// Series (route × consumer × key) kept with their minute and hour
    /// buckets, about 5 KiB each; further ones are counted in their
    /// route's `_other` series (100-20000).
    #[serde(default = "default_analytics_series")]
    pub max_series: u32,
    /// Export `gateway_api_consumer_requests_total` with a `consumer`
    /// label (tracked consumers only, the rest as `_other`). Off: the
    /// Prometheus output has no per-consumer series.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prometheus_consumer_label: bool,
}

fn default_analytics_consumers() -> u32 {
    500
}
fn default_analytics_series() -> u32 {
    1_000
}

impl Default for AnalyticsSettings {
    fn default() -> Self {
        Self {
            max_consumers: default_analytics_consumers(),
            max_series: default_analytics_series(),
            prometheus_consumer_label: false,
        }
    }
}

impl AnalyticsSettings {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `api_gateway.quotas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QuotaSettings {
    /// Save the day and month counters in the gateway's state directory
    /// (`--state-dir`), so a restart does not reset them. At most
    /// `flush_seconds` of counts are lost on a crash.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub persist: bool,
    /// How often changed counters are written (5-3600).
    #[serde(default = "default_flush")]
    pub flush_seconds: u32,
}

fn default_flush() -> u32 {
    30
}

impl Default for QuotaSettings {
    fn default() -> Self {
        Self {
            persist: true,
            flush_seconds: default_flush(),
        }
    }
}

impl QuotaSettings {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// An OAuth 2.0 token introspection endpoint (RFC 7662) and the client
/// the gateway authenticates to it as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IntrospectionProvider {
    pub id: String,
    /// As for `jwt_providers`: only this tenant's routes may use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// `https://` only.
    pub introspection_url: String,
    pub client_id: String,
    /// Absolute path of a file holding the client secret (read again at
    /// most once a minute; never part of the document).
    pub client_secret_file: PathBuf,
    /// How the client authenticates: HTTP basic (default) or in the form
    /// body.
    #[serde(default, skip_serializing_if = "ClientAuth::is_basic")]
    pub client_auth: ClientAuth,
    /// When set, the answer's `iss` must be exactly this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The answer's `aud` must contain one of these. Required unless
    /// `accept_any_audience`: an authorization server answers `active`
    /// for tokens of every resource it serves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Accept active tokens whatever their `aud` (only when the
    /// authorization server issues tokens for this API alone). Not
    /// together with `audiences`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_any_audience: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private_addresses: bool,
    /// Longest an active answer is reused, and never past the token's
    /// `exp` (0-3600; 0 asks every time).
    #[serde(default = "default_cache_seconds")]
    pub cache_seconds: u32,
    /// How long an inactive answer is reused (0-30).
    #[serde(default = "default_negative_cache")]
    pub negative_cache_seconds: u32,
    /// Answers kept (100-100000).
    #[serde(default = "default_cache_entries")]
    pub max_cache_entries: u32,
    /// One introspection call, connection included (100-10000 ms); a
    /// request is answered 503 when it runs out.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    /// Clock skew allowed for `exp` and `nbf` (0-300).
    #[serde(default = "default_leeway")]
    pub leeway_seconds: u32,
    /// The field that names the consumer (`jwt_subjects`): `sub` or
    /// `client_id` for client-credentials tokens.
    #[serde(default = "default_consumer_claim")]
    pub consumer_claim: String,
    #[serde(default = "default_scope_claim")]
    pub scope_claim: String,
}

/// How a confidential client authenticates (RFC 6749 §2.3.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// `Authorization: Basic` (`client_secret_basic`).
    #[default]
    Basic,
    /// `client_id` and `client_secret` in the form body
    /// (`client_secret_post`).
    Post,
}

impl ClientAuth {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn is_basic(&self) -> bool {
        *self == Self::Basic
    }
}

fn default_cache_seconds() -> u32 {
    60
}
fn default_negative_cache() -> u32 {
    5
}
fn default_cache_entries() -> u32 {
    10_000
}
fn default_timeout_ms() -> u32 {
    3_000
}

/// An OpenID Connect client for browser logins: the provider is found
/// through `issuer`'s discovery document; the login is the authorization
/// code flow with PKCE (S256), `state` and `nonce`; the session is a
/// cookie signed by the gateway that names a session kept in memory. When
/// the provider gives a refresh token, the session is confirmed with it as
/// often as the access token runs out (at most an hour apart).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OidcClient {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// `https://` issuer; `<issuer>/.well-known/openid-configuration` must
    /// name exactly this issuer.
    pub issuer: String,
    pub client_id: String,
    /// Absolute path of the client secret file; without one the client is
    /// public (PKCE only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "ClientAuth::is_basic")]
    pub client_auth: ClientAuth,
    /// Requested scopes; must contain `openid`.
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// The path the provider sends the browser back to (registered there
    /// as `https://<host><redirect_path>`).
    #[serde(default = "default_redirect_path")]
    pub redirect_path: String,
    /// The path that ends the session: a POST from the site itself only
    /// (`Origin`, or `Sec-Fetch-Site: same-origin`).
    #[serde(default = "default_logout_path")]
    pub logout_path: String,
    /// After a logout, send the browser to the provider's
    /// `end_session_endpoint` (when its discovery document names one), so
    /// that the user is logged out there too.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub provider_logout: bool,
    /// Where the browser goes after logout: a path on the same host.
    /// Without one, `/`. It is also where the provider sends the browser
    /// back to after its own logout (`post_logout_redirect_uri`, to be
    /// registered there as `https://<host><post_logout_path>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_logout_path: Option<String>,
    /// Absolute path of a file (a regular file, mode 0600 or 0400) with
    /// 32-4096 bytes: the session cookie's HMAC-SHA256 key and, derived
    /// with HKDF, the login cookie's AES-256-GCM key. Without one, a random
    /// key per process: sessions end when the gateway restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_key_file: Option<PathBuf>,
    /// How long a session lasts after login (300-604800 seconds). Without a
    /// refresh token from the provider (many give one for the scope
    /// `offline_access`), a user it disables keeps the session until it
    /// ends or they log out.
    #[serde(default = "default_session_seconds")]
    pub session_seconds: u32,
    /// Sessions kept (10-100000). When full, expired ones go; when it is
    /// still full of live sessions, a new login is refused (503) rather
    /// than ending another user's session.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u32,
    /// Sessions one subject may have (1-100); a further login ends that
    /// subject's oldest session.
    #[serde(default = "default_max_sessions_per_subject")]
    pub max_sessions_per_subject: u32,
    /// Used logins remembered so a replayed callback is refused (10-10000,
    /// ten minutes each). Logins in progress are not kept by the gateway:
    /// they travel in the browser's sealed login cookie.
    #[serde(default = "default_max_pending")]
    pub max_pending: u32,
    /// Where the ID token names the user's groups: a claim, or a path into
    /// one with dots (`realm_access.roles`). A list of texts or one text.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<JwtAlgorithm>,
    #[serde(default = "default_leeway")]
    pub leeway_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private_addresses: bool,
}

fn default_groups_claim() -> String {
    "groups".into()
}
fn default_oidc_scopes() -> Vec<String> {
    vec!["openid".into()]
}
fn default_redirect_path() -> String {
    "/_oidc/callback".into()
}
fn default_logout_path() -> String {
    "/_oidc/logout".into()
}
fn default_session_seconds() -> u32 {
    28_800
}
fn default_max_sessions() -> u32 {
    10_000
}
fn default_max_sessions_per_subject() -> u32 {
    5
}
fn default_max_pending() -> u32 {
    1_000
}

/// A consumer of the APIs and its credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Consumer {
    pub id: String,
    /// For people (1-128 printable characters).
    pub name: String,
    /// The tenant this consumer belongs to. A consumer with a tenant is
    /// accepted only on routes of that tenant (others answer 401, as for an
    /// unknown key); without one it is accepted on any route that uses
    /// `api_key` or `jwt`, and `scopes` are the only separation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// A disabled consumer's credentials are refused (401).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<ApiKey>,
    /// JWT subjects that are this consumer: `(provider, claim value)`;
    /// the provider is a `jwt_providers` or `introspection_providers` id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwt_subjects: Vec<JwtSubject>,
    /// Requests this consumer may make, all routes and keys together
    /// (routes with their own `quota` aside).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Quota>,
    /// Rate limit of this consumer over all routes with API
    /// authentication (GCRA, as `middlewares.rate_limit`; `key` is
    /// ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<crate::RateLimit>,
}

fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(b: &bool) -> bool {
    *b
}

/// An API key, by its id and the SHA-256 of the whole key. The key itself
/// is shown once, when it is issued, and never stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    /// 16 lower-case hex characters, the `<id>` of `pgk_<id>_<secret>`.
    pub id: String,
    /// `sha256:` and 64 lower-case hex characters.
    pub hash: String,
    /// What the key may do; routes list the scopes they need.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// For people (at most 128 printable characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    /// Unix seconds; from then on the key is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revoked: bool,
    /// Requests this key may make (besides the consumer's quota).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Quota>,
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .field("quota", &self.quota)
            .finish_non_exhaustive()
    }
}

impl ApiKey {
    /// Whether the key is accepted at `now` (unix seconds).
    pub fn active_at(&self, now: u64) -> bool {
        !self.revoked && self.expires_at.is_none_or(|e| now < e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JwtSubject {
    /// A `jwt_providers` id.
    pub provider: String,
    /// The value of the provider's `consumer_claim` (usually `sub`).
    pub subject: String,
}

/// An issuer of JWTs and where its public keys are published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JwtProvider {
    pub id: String,
    /// The tenant whose routes may use this provider; without one, any
    /// route may. A route of another tenant that names it is refused when
    /// the document is validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// The exact `iss` value.
    pub issuer: String,
    /// `aud` must contain one of these.
    pub audiences: Vec<String>,
    /// The JWKS document: `https://` only. Without it, the `jwks_uri` of
    /// the issuer's OpenID Connect discovery document
    /// (`<issuer>/.well-known/openid-configuration`, whose `issuer` must
    /// be exactly `issuer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// PEM roots that alone are trusted for `jwks_url` (a private CA);
    /// without it, the system's roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    /// Let `jwks_url` resolve to loopback, private, link-local or other
    /// non-public addresses. Off by default (no requests into the
    /// gateway's own network on a document's say-so).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private_addresses: bool,
    /// Accepted signature algorithms. HMAC algorithms and `none` do not
    /// exist here.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<JwtAlgorithm>,
    /// Clock skew allowed for `exp`, `nbf` and `iat` (0-300).
    #[serde(default = "default_leeway")]
    pub leeway_seconds: u32,
    /// How often the keys are fetched again (60-86400).
    #[serde(default = "default_refresh")]
    pub refresh_seconds: u32,
    /// A token with an unknown `kid` makes the gateway fetch the keys at
    /// most this often (1-3600).
    #[serde(default = "default_min_refetch")]
    pub min_refetch_seconds: u32,
    /// While the JWKS cannot be fetched, the last keys stay in use this
    /// long after they were fetched; then tokens are refused with 503
    /// (60-604800, at least `refresh_seconds`).
    #[serde(default = "default_max_stale")]
    pub max_stale_seconds: u32,
    /// The claim that names the consumer (`jwt_subjects`).
    #[serde(default = "default_consumer_claim")]
    pub consumer_claim: String,
    /// The claim with the token's scopes: a space-separated string or an
    /// array of strings (`scope`, `scp`).
    #[serde(default = "default_scope_claim")]
    pub scope_claim: String,
}

fn default_algorithms() -> Vec<JwtAlgorithm> {
    vec![JwtAlgorithm::RS256]
}
fn default_leeway() -> u32 {
    30
}
fn default_refresh() -> u32 {
    3_600
}
fn default_min_refetch() -> u32 {
    30
}
fn default_max_stale() -> u32 {
    86_400
}
fn default_consumer_claim() -> String {
    "sub".into()
}
fn default_scope_claim() -> String {
    "scope".into()
}

/// JWS algorithms with public keys (RFC 7518 §3, RFC 8037).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum JwtAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl JwtAlgorithm {
    pub const ALL: [JwtAlgorithm; 9] = [
        Self::RS256,
        Self::RS384,
        Self::RS512,
        Self::PS256,
        Self::PS384,
        Self::PS512,
        Self::ES256,
        Self::ES384,
        Self::EdDSA,
    ];

    /// The `alg` header value.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }

    /// Exact, case-sensitive (RFC 7515 §4.1.1).
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == s)
    }
}

/// `middlewares.api_key`: the request must carry an active API key of an
/// enabled consumer, with every scope listed here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiKeyAuth {
    /// The header that carries the key. Without it, `Authorization:
    /// Bearer <key>` or `X-API-Key: <key>` (both at once is refused).
    /// `authorization` means the Bearer form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Also accept the key in this query parameter. Off unless set: URLs
    /// end up in logs, histories and `Referer` headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_parameter: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Send the consumer's id upstream in this header; any copy the client
    /// sent is removed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_header: Option<String>,
}

/// `middlewares.jwt`: the request must carry `Authorization: Bearer <JWT>`
/// signed by the provider's keys, for one of its audiences, current, with
/// every scope listed here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct JwtAuth {
    /// A `jwt_providers` id.
    pub provider: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Refuse (403) tokens whose subject is not a consumer's
    /// `jwt_subjects`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_consumer: bool,
    /// Send the consumer's id upstream in this header; for a subject that
    /// is no consumer's, `jwt:<provider id>:<subject>` (never a bare
    /// subject, which could equal a consumer's id). Any copy the client
    /// sent, with `_` read as `-`, is removed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_header: Option<String>,
    /// Keep `Authorization` on the request sent upstream. Off: the token
    /// is removed once it is verified.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_token: bool,
}

/// `middlewares.introspection`: as `jwt`, for opaque access tokens that
/// `provider` (an `introspection_providers` id) says are active.
pub type IntrospectionAuth = JwtAuth;

/// `middlewares.oidc`: a browser session of `client` (an `oidc_clients`
/// id) is required; requests without one are sent to the provider to log
/// in (GET and HEAD) or refused with 401.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OidcAuth {
    pub client: String,
    /// Send the session's subject upstream in this header, as
    /// `oidc:<client id>:<sub>` (or the consumer's id when the subject is
    /// a consumer's); any copy the client sent is removed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_header: Option<String>,
    /// Send the ID token's `email` upstream in this header (removed from
    /// the client's request in any case).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_header: Option<String>,
    /// Groups that may pass (at most 64): a user in none of them gets 403.
    /// Empty: everybody who can log in. Compared exactly with the names in
    /// the client's `groups_claim`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Send the user's groups upstream in this header, separated by commas
    /// (`%`, commas and anything but printable ASCII in a name are
    /// percent-encoded); removed from the client's request in any case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_header: Option<String>,
}

/// Headers a credential or consumer header may not be.
const NOT_CREDENTIAL_HEADERS: [&str; 3] = ["cookie", "set-cookie", "proxy-authorization"];

pub(crate) fn header_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `https://host[:port]/path[?query]` with a DNS name or an IP literal, no
/// user information or fragment, printable ASCII only.
pub fn check_https_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_URL_LEN {
        return Err(format!("longer than {MAX_URL_LEN} characters"));
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains(['#', '\\', '"', '<', '>']) {
        return Err("must be printable ASCII without spaces, '#', '\\', '\"', '<' or '>'".into());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return Err("must not contain user information".into());
    }
    crate::check_origin(&format!("https://{authority}"))?;
    if authority.is_empty() {
        return Err("needs a host".into());
    }
    if !path.is_empty() && !path.starts_with('/') {
        return Err("the path must start with '/'".into());
    }
    Ok(())
}

/// What a provider id names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderKind {
    Jwt,
    Introspection,
    Oidc,
    Ldap,
}

impl Validator {
    pub(crate) fn api_gateway(&mut self, c: &crate::GatewayConfig) {
        let providers: BTreeMap<&str, (ProviderKind, Option<&str>)> = c
            .api_gateway
            .iter()
            .flat_map(|a| {
                a.jwt_providers
                    .iter()
                    .map(|p| (p.id.as_str(), (ProviderKind::Jwt, p.tenant.as_deref())))
                    .chain(a.introspection_providers.iter().map(|p| {
                        (
                            p.id.as_str(),
                            (ProviderKind::Introspection, p.tenant.as_deref()),
                        )
                    }))
                    .chain(
                        a.oidc_clients
                            .iter()
                            .map(|p| (p.id.as_str(), (ProviderKind::Oidc, p.tenant.as_deref()))),
                    )
                    .chain(
                        a.ldap_directories
                            .iter()
                            .map(|p| (p.id.as_str(), (ProviderKind::Ldap, p.tenant.as_deref()))),
                    )
            })
            .collect();
        if let Some(a) = &c.api_gateway {
            self.api_settings(a);
        }
        for (i, r) in c.routes.iter().enumerate() {
            let m = &r.middlewares;
            if !m.uses_api_gateway() {
                continue;
            }
            let p = format!("routes[{i}].middlewares");
            if c.api_gateway.is_none() {
                for (set, f) in [
                    (m.api_key.is_some(), "api_key"),
                    (m.jwt.is_some(), "jwt"),
                    (m.introspection.is_some(), "introspection"),
                    (m.oidc.is_some(), "oidc"),
                    (m.ldap.is_some(), "ldap"),
                    (m.quota.is_some(), "quota"),
                    (
                        m.rate_limit.is_some_and(|r| !r.key.is_ip()),
                        "rate_limit.key",
                    ),
                ] {
                    if set {
                        self.err(
                            format!("{p}.{f}"),
                            "needs the top-level 'api_gateway' section",
                        );
                    }
                }
            }
            let checks = [
                m.api_key.is_some(),
                m.jwt.is_some(),
                m.introspection.is_some(),
                m.oidc.is_some(),
                m.ldap.is_some(),
            ];
            if checks.iter().filter(|x| **x).count() > 1 {
                self.err(
                    &p,
                    "only one of api_key, jwt, introspection, oidc and ldap per route; use two routes",
                );
            }
            if !m.api_auth() {
                if m.quota.is_some() {
                    self.err(
                        format!("{p}.quota"),
                        "needs api_key, jwt, introspection, oidc or ldap on the route (quotas are per consumer)",
                    );
                }
                if m.rate_limit.is_some_and(|r| !r.key.is_ip()) {
                    self.err(
                        format!("{p}.rate_limit.key"),
                        "needs api_key, jwt, introspection, oidc or ldap on the route",
                    );
                }
                continue;
            }
            match m.rate_limit.map(|r| r.key) {
                Some(crate::RateLimitKey::ApiKey) if m.api_key.is_none() => self.err(
                    format!("{p}.rate_limit.key"),
                    "api_key needs middlewares.api_key",
                ),
                Some(crate::RateLimitKey::Subject) if m.api_key.is_some() => self.err(
                    format!("{p}.rate_limit.key"),
                    "subject needs jwt, introspection, oidc or ldap",
                ),
                _ => {}
            }
            if m.cache.is_some() {
                self.err(
                    format!("{p}.cache"),
                    "a cached response would be served to every consumer; not with API authentication",
                );
            }
            if !m.basic_auth.is_empty() {
                self.err(
                    format!("{p}.basic_auth"),
                    "basic_auth and API credentials both authenticate the request; choose one",
                );
            }
            if c.api_gateway.is_some() {
                let wanted = [
                    (
                        m.jwt.as_ref().map(|j| &j.provider),
                        ProviderKind::Jwt,
                        "jwt.provider",
                        "jwt_providers",
                    ),
                    (
                        m.introspection.as_ref().map(|j| &j.provider),
                        ProviderKind::Introspection,
                        "introspection.provider",
                        "introspection_providers",
                    ),
                    (
                        m.oidc.as_ref().map(|o| &o.client),
                        ProviderKind::Oidc,
                        "oidc.client",
                        "oidc_clients",
                    ),
                    (
                        m.ldap.as_ref().map(|l| &l.directory),
                        ProviderKind::Ldap,
                        "ldap.directory",
                        "ldap_directories",
                    ),
                ];
                for (id, kind, field, list) in wanted {
                    let Some(id) = id else { continue };
                    match providers.get(id.as_str()) {
                        Some((k, tenant)) if *k == kind => {
                            if tenant.is_some_and(|t| t != r.tenant) {
                                self.err(
                                    format!("{p}.{field}"),
                                    format!(
                                        "{} '{id}' belongs to another tenant",
                                        match kind {
                                            ProviderKind::Oidc => "client",
                                            ProviderKind::Ldap => "directory",
                                            _ => "provider",
                                        }
                                    ),
                                );
                            }
                        }
                        _ => self.err(format!("{p}.{field}"), format!("no {list} entry '{id}'")),
                    }
                }
            }
            if m.oidc.is_some() {
                for l in &r.listeners {
                    if c.listeners
                        .iter()
                        .any(|x| &x.name == l && x.protocol != crate::ListenerProtocol::Https)
                    {
                        self.err(
                            format!("{p}.oidc"),
                            format!(
                                "listener '{l}' is not https; the session cookie is Secure and works only over HTTPS"
                            ),
                        );
                    }
                }
            }
            if !matches!(
                r.action,
                RouteAction::Forward { .. } | RouteAction::Php(_) | RouteAction::Ai(_)
            ) {
                self.err(
                    &p,
                    "API authentication needs a forward, php or ai route (it guards an API)",
                );
            }
        }
    }

    /// The route-level settings, also checked by
    /// `GatewayConfig::validate_middlewares`.
    pub(crate) fn api_middlewares(&mut self, p: &str, m: &Middlewares) {
        if let Some(k) = &m.api_key {
            let q = format!("{p}.api_key");
            if let Some(h) = &k.header {
                self.credential_header(&format!("{q}.header"), h);
            }
            if let Some(name) = &k.query_parameter
                && (name.is_empty()
                    || name.len() > 64
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
            {
                self.err(
                    format!("{q}.query_parameter"),
                    "must be 1-64 characters of A-Z, a-z, 0-9, '_', '-' or '.'",
                );
            }
            self.scopes(&format!("{q}.scopes"), &k.scopes);
            if let Some(h) = &k.consumer_header {
                self.consumer_header(&format!("{q}.consumer_header"), h, k.header.as_deref());
            }
        }
        for (j, f) in [(&m.jwt, "jwt"), (&m.introspection, "introspection")] {
            let Some(j) = j else { continue };
            let q = format!("{p}.{f}");
            self.id(&format!("{q}.provider"), &j.provider);
            self.scopes(&format!("{q}.scopes"), &j.scopes);
            if let Some(h) = &j.consumer_header {
                self.consumer_header(&format!("{q}.consumer_header"), h, None);
            }
        }
        if let Some(o) = &m.oidc {
            let q = format!("{p}.oidc");
            self.id(&format!("{q}.client"), &o.client);
            for (f, h) in [
                ("consumer_header", &o.consumer_header),
                ("email_header", &o.email_header),
                ("groups_header", &o.groups_header),
            ] {
                if let Some(h) = h {
                    self.consumer_header(&format!("{q}.{f}"), h, None);
                }
            }
            let same = |a: &Option<String>, b: &Option<String>| matches!((a, b), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b));
            if same(&o.consumer_header, &o.email_header) {
                self.err(format!("{q}.email_header"), "is the consumer header");
            }
            if same(&o.groups_header, &o.consumer_header) || same(&o.groups_header, &o.email_header)
            {
                self.err(
                    format!("{q}.groups_header"),
                    "is the consumer or the e-mail header",
                );
            }
            if o.groups.len() > MAX_ROUTE_GROUPS {
                self.err(
                    format!("{q}.groups"),
                    format!("more than {MAX_ROUTE_GROUPS} groups"),
                );
            }
            for (i, g) in o.groups.iter().enumerate() {
                if g.is_empty() || g.len() > 256 || g.chars().any(char::is_control) {
                    self.err(
                        format!("{q}.groups[{i}]"),
                        "must be 1-256 bytes without control characters",
                    );
                }
            }
        }
        if let Some(l) = &m.ldap {
            self.ldap_middleware(p, l);
        }
        if let Some(quota) = &m.quota {
            self.quota(&format!("{p}.quota"), quota, true);
        }
    }

    fn quota(&mut self, at: &str, q: &Quota, may_be_empty: bool) {
        if !may_be_empty && q.is_empty() {
            self.err(
                at,
                "needs at least one of per_minute, per_hour, per_day, per_month",
            );
        }
        for (name, v) in ["per_minute", "per_hour", "per_day", "per_month"]
            .into_iter()
            .zip(q.limits())
        {
            if v.is_some_and(|v| !(1..=MAX_QUOTA).contains(&v)) {
                self.err(format!("{at}.{name}"), format!("must be 1-{MAX_QUOTA}"));
            }
        }
    }

    /// An absolute path of at most 1024 bytes (files the gateway reads, and
    /// folders it writes in).
    pub(crate) fn file_path(&mut self, at: &str, path: &std::path::Path) {
        if !path.is_absolute()
            || path.as_os_str().len() > 1_024
            || path.as_os_str().as_encoded_bytes().contains(&0)
        {
            self.err(at, "must be an absolute path of at most 1024 bytes");
        }
    }

    fn claim_name(&mut self, at: &str, claim: &str) {
        if claim.is_empty() || claim.len() > 64 || !claim.bytes().all(|b| b.is_ascii_graphic()) {
            self.err(at, "must be 1-64 printable ASCII characters");
        }
    }

    /// A path on the gateway's own host.
    fn local_path(&mut self, at: &str, path: &str) {
        if !is_local_path(path) || path.contains('?') {
            self.err(
                at,
                "must be a path starting with a single '/', printable ASCII without '?', '#' or '\\', at most 1024 bytes",
            );
        }
    }

    fn credential_header(&mut self, at: &str, h: &str) {
        let lower = h.to_ascii_lowercase();
        if !header_name_ok(h) {
            self.err(at, "must be an HTTP header name");
        } else if crate::RESERVED_HEADERS.contains(&lower.as_str())
            || NOT_CREDENTIAL_HEADERS.contains(&lower.as_str())
        {
            self.err(at, format!("'{lower}' cannot carry an API key"));
        }
    }

    pub(crate) fn consumer_header(&mut self, at: &str, h: &str, key_header: Option<&str>) {
        let lower = h.to_ascii_lowercase();
        if !header_name_ok(h) {
            self.err(at, "must be an HTTP header name");
        } else if crate::RESERVED_HEADERS.contains(&lower.as_str())
            || NOT_CREDENTIAL_HEADERS.contains(&lower.as_str())
            || matches!(lower.as_str(), "authorization" | "x-api-key")
            || key_header.is_some_and(|k| k.eq_ignore_ascii_case(h))
        {
            self.err(at, format!("'{lower}' cannot be the consumer header"));
        }
    }

    fn scopes(&mut self, at: &str, scopes: &[String]) {
        if scopes.len() > MAX_SCOPES {
            self.err(at, format!("more than {MAX_SCOPES} scopes"));
        }
        let mut seen = BTreeSet::new();
        for (i, s) in scopes.iter().enumerate() {
            if !is_scope(s) {
                self.err(
                    format!("{at}[{i}]"),
                    format!(
                        "must be 1-{MAX_SCOPE_LEN} printable ASCII characters without spaces, '\"' or '\\'"
                    ),
                );
            } else if !seen.insert(s.as_str()) {
                self.err(format!("{at}[{i}]"), "listed twice");
            }
        }
    }

    pub(crate) fn text(&mut self, at: &str, s: &str, max: usize) {
        if s.is_empty() || s.len() > max || s.chars().any(char::is_control) {
            self.err(
                at,
                format!("must be 1-{max} characters without control characters"),
            );
        }
    }

    fn api_settings(&mut self, a: &ApiGatewaySettings) {
        if a.consumers.len() > MAX_CONSUMERS {
            self.err(
                "api_gateway.consumers",
                format!("more than {MAX_CONSUMERS} consumers"),
            );
            return;
        }
        if a.jwt_providers.len() > MAX_JWT_PROVIDERS {
            self.err(
                "api_gateway.jwt_providers",
                format!("more than {MAX_JWT_PROVIDERS} providers"),
            );
            return;
        }
        if a.introspection_providers.len() > MAX_INTROSPECTION_PROVIDERS {
            self.err(
                "api_gateway.introspection_providers",
                format!("more than {MAX_INTROSPECTION_PROVIDERS} providers"),
            );
            return;
        }
        if a.oidc_clients.len() > MAX_OIDC_CLIENTS {
            self.err(
                "api_gateway.oidc_clients",
                format!("more than {MAX_OIDC_CLIENTS} clients"),
            );
            return;
        }
        if a.ldap_directories.len() > crate::ldap::MAX_LDAP_DIRECTORIES {
            self.err(
                "api_gateway.ldap_directories",
                format!(
                    "more than {} directories",
                    crate::ldap::MAX_LDAP_DIRECTORIES
                ),
            );
            return;
        }
        let an = &a.analytics;
        if !(10..=10_000).contains(&an.max_consumers) {
            self.err("api_gateway.analytics.max_consumers", "must be 10-10000");
        }
        if !(100..=20_000).contains(&an.max_series) {
            self.err("api_gateway.analytics.max_series", "must be 100-20000");
        }
        if !(5..=3_600).contains(&a.quotas.flush_seconds) {
            self.err("api_gateway.quotas.flush_seconds", "must be 5-3600");
        }
        let mut provider_ids = BTreeSet::new();
        self.introspection_providers(a, &mut provider_ids);
        self.oidc_clients(a, &mut provider_ids);
        self.ldap_directories(a, &mut provider_ids);
        for (i, p) in a.jwt_providers.iter().enumerate() {
            let at = format!("api_gateway.jwt_providers[{i}]");
            self.id(&format!("{at}.id"), &p.id);
            if !provider_ids.insert(p.id.as_str()) {
                self.err(
                    format!("{at}.id"),
                    format!("duplicate provider or client id '{}'", p.id),
                );
            }
            if let Some(t) = &p.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            self.text(&format!("{at}.issuer"), &p.issuer, 1_024);
            if p.audiences.is_empty() || p.audiences.len() > MAX_AUDIENCES {
                self.err(
                    format!("{at}.audiences"),
                    format!("must list 1-{MAX_AUDIENCES} audiences"),
                );
            }
            for (j, aud) in p.audiences.iter().enumerate() {
                self.text(&format!("{at}.audiences[{j}]"), aud, 1_024);
            }
            match &p.jwks_url {
                Some(url) => {
                    if let Err(why) = check_https_url(url) {
                        self.err(format!("{at}.jwks_url"), why);
                    }
                }
                None => {
                    if let Err(why) = check_issuer_url(&p.issuer) {
                        self.err(
                            format!("{at}.issuer"),
                            format!("without jwks_url the issuer is discovered, so it {why}"),
                        );
                    }
                }
            }
            if let Some(ca) = &p.ca_bundle {
                self.file_path(&format!("{at}.ca_bundle"), ca);
            }
            let algs: BTreeSet<_> = p.algorithms.iter().collect();
            if p.algorithms.is_empty() || algs.len() != p.algorithms.len() {
                self.err(
                    format!("{at}.algorithms"),
                    "must list at least one algorithm, each once",
                );
            }
            if p.leeway_seconds > MAX_LEEWAY_SECONDS {
                self.err(
                    format!("{at}.leeway_seconds"),
                    format!("must be at most {MAX_LEEWAY_SECONDS}"),
                );
            }
            if !(60..=86_400).contains(&p.refresh_seconds) {
                self.err(format!("{at}.refresh_seconds"), "must be 60-86400");
            }
            if !(1..=3_600).contains(&p.min_refetch_seconds) {
                self.err(format!("{at}.min_refetch_seconds"), "must be 1-3600");
            }
            if !(60..=604_800).contains(&p.max_stale_seconds)
                || p.max_stale_seconds < p.refresh_seconds
            {
                self.err(
                    format!("{at}.max_stale_seconds"),
                    "must be 60-604800 and at least refresh_seconds",
                );
            }
            self.claim_name(&format!("{at}.consumer_claim"), &p.consumer_claim);
            self.claim_name(&format!("{at}.scope_claim"), &p.scope_claim);
        }

        let mut consumer_ids = BTreeSet::new();
        let mut key_ids = BTreeMap::new();
        let mut subjects = BTreeMap::new();
        for (i, c) in a.consumers.iter().enumerate() {
            let at = format!("api_gateway.consumers[{i}]");
            self.id(&format!("{at}.id"), &c.id);
            if !consumer_ids.insert(c.id.as_str()) {
                self.err(format!("{at}.id"), format!("duplicate consumer '{}'", c.id));
            }
            if let Some(t) = &c.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            self.text(&format!("{at}.name"), &c.name, 128);
            if c.tags.len() > MAX_TAGS {
                self.err(format!("{at}.tags"), format!("more than {MAX_TAGS} tags"));
            }
            for (j, t) in c.tags.iter().enumerate() {
                if !is_valid_id(t) || t.len() > 64 {
                    self.err(
                        format!("{at}.tags[{j}]"),
                        "must be 1-64 characters of a-z, 0-9, '.', '_' or '-'",
                    );
                }
            }
            if c.api_keys.len() > MAX_KEYS_PER_CONSUMER {
                self.err(
                    format!("{at}.api_keys"),
                    format!("more than {MAX_KEYS_PER_CONSUMER} keys"),
                );
            }
            for (j, k) in c.api_keys.iter().enumerate() {
                let kat = format!("{at}.api_keys[{j}]");
                if !is_api_key_id(&k.id) {
                    self.err(
                        format!("{kat}.id"),
                        format!("must be {API_KEY_ID_LEN} lower-case hex characters"),
                    );
                } else if let Some(other) = key_ids.insert(k.id.as_str(), c.id.as_str()) {
                    self.err(
                        format!("{kat}.id"),
                        format!("key id '{}' is also used by consumer '{other}'", k.id),
                    );
                }
                if parse_api_key_hash(&k.hash).is_none() {
                    self.err(
                        format!("{kat}.hash"),
                        "must be 'sha256:' and 64 lower-case hex characters",
                    );
                }
                self.scopes(&format!("{kat}.scopes"), &k.scopes);
                if let Some(l) = &k.label {
                    self.text(&format!("{kat}.label"), l, 128);
                }
                if let (Some(c), Some(e)) = (k.created_at, k.expires_at)
                    && e < c
                {
                    self.err(format!("{kat}.expires_at"), "is before created_at");
                }
                if let Some(q) = &k.quota {
                    self.quota(&format!("{kat}.quota"), q, false);
                }
            }
            if let Some(q) = &c.quota {
                self.quota(&format!("{at}.quota"), q, false);
            }
            if let Some(rl) = &c.rate_limit {
                self.rate_limit(&format!("{at}.rate_limit"), rl);
                if !rl.key.is_ip() {
                    self.err(
                        format!("{at}.rate_limit.key"),
                        "a consumer's rate limit is always the consumer's; leave key out",
                    );
                }
            }
            if c.jwt_subjects.len() > MAX_SUBJECTS_PER_CONSUMER {
                self.err(
                    format!("{at}.jwt_subjects"),
                    format!("more than {MAX_SUBJECTS_PER_CONSUMER} subjects"),
                );
            }
            for (j, s) in c.jwt_subjects.iter().enumerate() {
                let sat = format!("{at}.jwt_subjects[{j}]");
                if !provider_ids.contains(s.provider.as_str()) {
                    self.err(
                        format!("{sat}.provider"),
                        format!(
                            "no jwt_providers, introspection_providers, oidc_clients or ldap_directories entry '{}'",
                            s.provider
                        ),
                    );
                }
                self.text(&format!("{sat}.subject"), &s.subject, 256);
                if let Some(other) =
                    subjects.insert((s.provider.as_str(), s.subject.as_str()), c.id.as_str())
                {
                    self.err(
                        &sat,
                        format!("this subject already belongs to consumer '{other}'"),
                    );
                }
            }
        }
    }

    fn introspection_providers<'a>(
        &mut self,
        a: &'a ApiGatewaySettings,
        ids: &mut BTreeSet<&'a str>,
    ) {
        for (i, p) in a.introspection_providers.iter().enumerate() {
            let at = format!("api_gateway.introspection_providers[{i}]");
            self.id(&format!("{at}.id"), &p.id);
            if !ids.insert(p.id.as_str()) {
                self.err(
                    format!("{at}.id"),
                    format!("duplicate provider or client id '{}'", p.id),
                );
            }
            if let Some(t) = &p.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            if let Err(why) = check_https_url(&p.introspection_url) {
                self.err(format!("{at}.introspection_url"), why);
            }
            self.client_id(&format!("{at}.client_id"), &p.client_id);
            self.file_path(&format!("{at}.client_secret_file"), &p.client_secret_file);
            if let Some(ca) = &p.ca_bundle {
                self.file_path(&format!("{at}.ca_bundle"), ca);
            }
            if let Some(iss) = &p.issuer {
                self.text(&format!("{at}.issuer"), iss, 1_024);
            }
            if p.audiences.len() > MAX_AUDIENCES {
                self.err(
                    format!("{at}.audiences"),
                    format!("more than {MAX_AUDIENCES} audiences"),
                );
            }
            match (p.audiences.is_empty(), p.accept_any_audience) {
                (true, false) => self.err(
                    format!("{at}.audiences"),
                    format!(
                        "must list 1-{MAX_AUDIENCES} audiences (or set accept_any_audience): the server answers active for tokens of its other resources too"
                    ),
                ),
                (false, true) => self.err(
                    format!("{at}.accept_any_audience"),
                    "cannot be set together with audiences",
                ),
                _ => {}
            }
            for (j, aud) in p.audiences.iter().enumerate() {
                self.text(&format!("{at}.audiences[{j}]"), aud, 1_024);
            }
            if p.cache_seconds > 3_600 {
                self.err(format!("{at}.cache_seconds"), "must be 0-3600");
            }
            if p.negative_cache_seconds > 30 {
                self.err(format!("{at}.negative_cache_seconds"), "must be 0-30");
            }
            if !(100..=100_000).contains(&p.max_cache_entries) {
                self.err(format!("{at}.max_cache_entries"), "must be 100-100000");
            }
            if !(100..=10_000).contains(&p.timeout_ms) {
                self.err(format!("{at}.timeout_ms"), "must be 100-10000");
            }
            if p.leeway_seconds > MAX_LEEWAY_SECONDS {
                self.err(
                    format!("{at}.leeway_seconds"),
                    format!("must be at most {MAX_LEEWAY_SECONDS}"),
                );
            }
            self.claim_name(&format!("{at}.consumer_claim"), &p.consumer_claim);
            self.claim_name(&format!("{at}.scope_claim"), &p.scope_claim);
        }
    }

    fn oidc_clients<'a>(&mut self, a: &'a ApiGatewaySettings, ids: &mut BTreeSet<&'a str>) {
        for (i, c) in a.oidc_clients.iter().enumerate() {
            let at = format!("api_gateway.oidc_clients[{i}]");
            self.id(&format!("{at}.id"), &c.id);
            if !ids.insert(c.id.as_str()) {
                self.err(
                    format!("{at}.id"),
                    format!("duplicate provider or client id '{}'", c.id),
                );
            }
            if let Some(t) = &c.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            if let Err(why) = check_issuer_url(&c.issuer) {
                self.err(format!("{at}.issuer"), why);
            }
            self.client_id(&format!("{at}.client_id"), &c.client_id);
            for (f, path) in [
                ("client_secret_file", &c.client_secret_file),
                ("cookie_key_file", &c.cookie_key_file),
                ("ca_bundle", &c.ca_bundle),
            ] {
                if let Some(path) = path {
                    self.file_path(&format!("{at}.{f}"), path);
                }
            }
            self.scopes(&format!("{at}.scopes"), &c.scopes);
            if !c.scopes.iter().any(|s| s == "openid") {
                self.err(format!("{at}.scopes"), "must contain 'openid'");
            }
            self.claim_name(&format!("{at}.groups_claim"), &c.groups_claim);
            self.local_path(&format!("{at}.redirect_path"), &c.redirect_path);
            self.local_path(&format!("{at}.logout_path"), &c.logout_path);
            if c.redirect_path == c.logout_path {
                self.err(format!("{at}.logout_path"), "is the redirect path");
            }
            if let Some(p) = &c.post_logout_path {
                self.local_path(&format!("{at}.post_logout_path"), p);
            }
            if !(300..=604_800).contains(&c.session_seconds) {
                self.err(format!("{at}.session_seconds"), "must be 300-604800");
            }
            if !(10..=100_000).contains(&c.max_sessions) {
                self.err(format!("{at}.max_sessions"), "must be 10-100000");
            }
            if !(1..=100).contains(&c.max_sessions_per_subject) {
                self.err(format!("{at}.max_sessions_per_subject"), "must be 1-100");
            }
            if !(10..=10_000).contains(&c.max_pending) {
                self.err(format!("{at}.max_pending"), "must be 10-10000");
            }
            let algs: BTreeSet<_> = c.algorithms.iter().collect();
            if c.algorithms.is_empty() || algs.len() != c.algorithms.len() {
                self.err(
                    format!("{at}.algorithms"),
                    "must list at least one algorithm, each once",
                );
            }
            if c.leeway_seconds > MAX_LEEWAY_SECONDS {
                self.err(
                    format!("{at}.leeway_seconds"),
                    format!("must be at most {MAX_LEEWAY_SECONDS}"),
                );
            }
        }
    }

    /// An OAuth client id: 1-256 printable ASCII characters (it is sent in
    /// forms and the basic-auth header).
    fn client_id(&mut self, at: &str, id: &str) {
        if id.is_empty() || id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()) {
            self.err(
                at,
                "must be 1-256 printable ASCII characters without spaces",
            );
        }
    }

    pub(crate) fn rate_limit(&mut self, at: &str, rl: &crate::RateLimit) {
        use crate::bounds::{MAX_RATE, MAX_RATE_PERIOD_SECONDS};
        if !(1..=MAX_RATE).contains(&rl.average) || !(1..=MAX_RATE).contains(&rl.burst) {
            self.err(
                at,
                format!("average and burst must be between 1 and {MAX_RATE}"),
            );
        }
        if !(1..=MAX_RATE_PERIOD_SECONDS).contains(&rl.period_seconds) {
            self.err(
                format!("{at}.period_seconds"),
                format!("must be between 1 and {MAX_RATE_PERIOD_SECONDS}"),
            );
        }
    }
}

/// A path on the gateway's own host: one leading `/` (never `//` or
/// `/\\`, which browsers read as another host), printable ASCII without
/// `#` or `\\`, at most 1024 bytes.
pub fn is_local_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 1_024
        && path.bytes().all(|b| b.is_ascii_graphic())
        && !path.contains(['#', '\\'])
}

/// An issuer whose discovery document is fetched: an `https://` URL
/// without a query.
pub fn check_issuer_url(issuer: &str) -> Result<(), String> {
    check_https_url(issuer)?;
    if issuer.contains('?') {
        return Err("must not contain a query".into());
    }
    Ok(())
}
