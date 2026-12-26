//! Configuration schema of Ployrix Gateway.
//!
//! The control plane (Ployrix, or an operator's file for the standalone
//! gateway) produces one [`GatewayConfig`] document. The gateway validates it
//! as a whole, compiles it into an in-memory routing snapshot and swaps that
//! snapshot atomically. A document that fails [`GatewayConfig::validate`] is
//! never applied, so traffic keeps flowing on the last valid snapshot.
//!
//! This crate is deliberately small (serde only) so Ployrix can depend on it
//! to build and pre-validate documents before sending them.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

pub mod ai_gateway;
pub mod api_gateway;
mod balancing;
pub mod blocklist;
mod client_certificate;
mod cors;
pub mod cut_off;
mod forward_auth;
pub mod ldap;
pub mod log_line;
pub mod modules;
pub mod path_regex;
pub mod path_replace;
pub mod security_headers;
pub mod shared_usage;
mod sticky;
mod unreadable;
mod upstream_tls;
pub mod waf;
pub use ai_gateway::{AiGatewaySettings, AiRoute};
pub use api_gateway::{
    ApiGatewaySettings, ApiKeyAuth, IntrospectionAuth, JwtAuth, OidcAuth, Quota,
};
pub use balancing::{HashBy, MAX_EXPECT_BODY, Statuses};
pub use client_certificate::{
    ClientCertificate, MAX_CLIENT_CA_BYTES, MAX_CLIENT_CERTIFICATES, MAX_CLIENT_CRL_BYTES,
    fingerprint_entry,
};
pub use cors::{Cors, CorsOrigin, MAX_CORS_AGE_SECONDS};
pub use forward_auth::{ForwardAuth, MAX_FORWARD_AUTH_HEADERS};
pub use ldap::{LdapAuth, LdapDirectory};
pub use modules::{ModuleId, ModuleSet, Modules};
pub use security_headers::{
    FrameOptions, OpenerPolicy, ResolvedSecurityHeaders, ResourcePolicy, SecurityHeaders,
    SecurityProfile,
};
pub use sticky::{MAX_STICKY_AGE_SECONDS, Sticky};
pub use unreadable::unreadable;
pub use upstream_tls::{
    HttpsAddress, HttpsHost, MAX_UPSTREAM_CA_BYTES, MAX_UPSTREAM_PINS, UpstreamClientCertificate,
    UpstreamTls,
};
pub use waf::{WafEndpoint, WafFailMode, WafPolicy};

/// The schema version this crate reads and writes.
pub const SCHEMA_VERSION: u32 = 1;

/// Upper bounds that keep a single document from exhausting the gateway.
pub mod bounds {
    /// The text a `respond` action may send (`action.body`).
    pub const MAX_RESPOND_BODY_BYTES: usize = 1024;
    /// A `redirect` action's URL (`action.to`).
    pub const MAX_REDIRECT_URL_LEN: usize = 2048;
    pub const MAX_LISTENERS: usize = 64;
    pub const MAX_CERTIFICATES: usize = 50_000;
    pub const MAX_UPSTREAMS: usize = 50_000;
    pub const MAX_ROUTES: usize = 100_000;
    pub const MAX_TCP_ROUTES: usize = 10_000;
    pub const MAX_UDP_ROUTES: usize = 1_000;
    /// Protocol names in a TCP route's `tls.alpn`.
    pub const MAX_ALPN: usize = 16;
    pub const MAX_TARGETS_PER_UPSTREAM: usize = 1_024;
    pub const MAX_HOSTS_PER_ROUTE: usize = 256;
    /// Hosts of routes on listeners, all together: a route for 3 hosts on 2
    /// listeners takes 6. The gateway keeps an entry for each.
    pub const MAX_PLACES: usize = 1_000_000;
    pub const MAX_HOSTS_PER_CERTIFICATE: usize = 10_000;
    pub const MAX_WEIGHT: u32 = 1_000;
    pub const MAX_TOTAL_WEIGHT: u32 = 65_536;
    pub const MAX_ID_LEN: usize = 128;
    pub const MAX_TRUSTED_PROXIES: usize = 64;
    pub const MAX_PATH_PREFIX_LEN: usize = 1_024;
    pub const MAX_REVISION_LEN: usize = 128;
    pub const MAX_HEADER_MATCHES: usize = 8;
    pub const MAX_QUERY_MATCHES: usize = 8;
    pub const MAX_QUERY_NAME_LEN: usize = 128;
    pub const MAX_METHOD_MATCHES: usize = 9;
    pub const MAX_IP_ALLOWLIST: usize = 256;
    pub const MAX_BASIC_AUTH_USERS: usize = 64;
    pub const MAX_SET_HEADERS: usize = 32;
    pub const MAX_SET_HEADER_VALUE_LEN: usize = 1_024;
    pub const MAX_RATE: u32 = 1_000_000;
    pub const MAX_RATE_PERIOD_SECONDS: u32 = 3_600;
    pub const MAX_ACME_CERTIFICATES: usize = 10_000;
    /// Names per ACME certificate (Let's Encrypt allows 100).
    pub const MAX_ACME_HOSTS: usize = 100;
    pub const MAX_ACME_CONTACTS: usize = 4;
    pub const MAX_HEADER_VALUE_LEN: usize = 256;
    /// Distinct target names in one document.
    pub const MAX_TARGET_NAMES: usize = 10_000;
    /// Addresses kept per resolved target name.
    pub const MAX_ADDRESSES_PER_NAME: usize = 32;
    /// Other gateway nodes asked for ACME challenges.
    pub const MAX_CHALLENGE_PEERS: usize = 16;
    /// One custom error page (inline or a file of `errors.dir`).
    pub const MAX_ERROR_PAGE_BYTES: usize = 64 * 1024;
    /// All custom error pages of one route.
    pub const MAX_ERROR_PAGES_PER_ROUTE_BYTES: usize = 512 * 1024;
    /// All custom error pages of the document (inline and from files).
    pub const MAX_ERROR_PAGES_TOTAL_BYTES: usize = 32 * 1024 * 1024;
    /// Entries of `errors.status`.
    pub const MAX_ERROR_STATUS_ENTRIES: usize = 32;
    /// Entries of `countries.allow` and of `countries.deny`.
    pub const MAX_COUNTRIES: usize = 300;
}

/// A complete gateway configuration document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Schema version; must equal [`SCHEMA_VERSION`].
    pub version: u32,
    /// Opaque label chosen by the producer (for example a hash or a counter).
    /// The gateway echoes it back in its status so the producer can tell
    /// which document is live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    /// How often the certificate and key files of `certificates` are
    /// checked for changes (modification time, size, file identity); a
    /// changed pair is loaded and served to new connections, a broken one
    /// is reported and the loaded certificate kept. 0 turns it off.
    #[serde(
        default = "default_cert_watch_ms",
        skip_serializing_if = "is_default_cert_watch"
    )]
    pub certificate_watch_interval_ms: u64,
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Routes for `tcp` listeners: raw TCP, TLS passed on as it is and TLS
    /// that ends at the gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_routes: Vec<TcpRoute>,
    /// Routes for `udp` listeners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_routes: Vec<UdpRoute>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub resolver: Resolver,
    /// Certificates the gateway obtains and renews itself (HTTP-01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<Acme>,
    /// The response cache; routes opt in with `middlewares.cache`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheSettings>,
    /// Settings for several gateway nodes serving the same names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterSettings>,
    /// The databases of `middlewares.countries` and `middlewares.asn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<GeoIp>,
    /// Clients no route answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocklist: Option<blocklist::Blocklist>,
    /// The gateway's own error pages (no route, upstream down, ...).
    #[serde(default, skip_serializing_if = "ErrorPageSettings::is_default")]
    pub error_pages: ErrorPageSettings,
    /// Capability modules switched off (or, later, on): `{"http_cache":
    /// {"enabled": false}}`. Unlisted modules keep their default (see
    /// [`modules`]).
    #[serde(default, skip_serializing_if = "Modules::is_empty")]
    pub modules: Modules,
    /// Consumers, API keys and JWT issuers (the `api_gateway` module);
    /// routes use them with `middlewares.api_key` and `middlewares.jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_gateway: Option<ApiGatewaySettings>,
    /// AI providers, models, prices and budgets (the `ai_gateway`
    /// module); routes serve them with the `ai` action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_gateway: Option<AiGatewaySettings>,
    /// Where the web application firewall is (the `waf` module); routes
    /// opt in with their `waf` policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafEndpoint>,
    /// Security headers for routes without their own
    /// `middlewares.security_headers`. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_headers: Option<SecurityHeaders>,
    /// A host name is its tenant's on every HTTP and HTTPS listener: routes
    /// of other tenants for every host (`*`) do not answer for it where it
    /// has no route, but for `redirect_https` on an HTTP listener. Always so
    /// for the names of the installation's own tenant, `system`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive_hosts: bool,
}

/// Databases that say where an address belongs (MaxMind DB format). The
/// gateway does not ship one; the operator downloads them under the
/// provider's licence. At least one is needed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GeoIp {
    /// Absolute path of a country `.mmdb` file (GeoLite2-Country, DB-IP
    /// Country Lite, IPinfo country). It is read again on every
    /// configuration apply, so replacing the file and applying the same
    /// document loads the new data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<PathBuf>,
    /// Absolute path of an `.mmdb` file with the network operator (AS
    /// number) of each address (GeoLite2-ASN, DB-IP ASN Lite, IPinfo ASN).
    /// Read like `database`, but only while a rule names an AS number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_database: Option<PathBuf>,
}

/// How the gateway's built-in error pages look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ErrorPageSettings {
    /// Show the Ployrix logo and the "Served by Ployrix Gateway" link.
    /// `false` gives a neutral page (white label).
    #[serde(default = "default_true")]
    pub branding: bool,
}

/// Ten seconds: a renewal by an outside tool (certbot, cert-manager's
/// files) is served within seconds, for a `stat` of two files per
/// certificate.
fn default_cert_watch_ms() -> u64 {
    10_000
}

fn is_default_cert_watch(v: &u64) -> bool {
    *v == default_cert_watch_ms()
}

fn default_true() -> bool {
    true
}

impl Default for ErrorPageSettings {
    fn default() -> Self {
        Self { branding: true }
    }
}

impl ErrorPageSettings {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Several gateway nodes behind one name: a CA's HTTP-01 validation may
/// reach any of them, while only the node that ordered the certificate
/// knows the answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClusterSettings {
    /// HTTP listener addresses of the other nodes. A challenge this node
    /// does not know is asked of them in turn (plain HTTP, the client's
    /// Host kept, 2 s each); a request already forwarded by a node is
    /// never forwarded again. A peer may answer a CA for any host this
    /// node serves: the list is the gateway owner's to set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenge_peers: Vec<SocketAddr>,
}

/// The process-wide response cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CacheSettings {
    /// Memory for cached responses (headers and bodies).
    #[serde(default = "default_cache_memory")]
    pub memory_bytes: u64,
    /// Larger responses are passed through without being stored.
    #[serde(default = "default_cache_object")]
    pub max_object_bytes: u64,
    /// A second tier on disk: every stored response is also written
    /// there, survives restarts, and answers when memory has evicted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskCache>,
}

/// The cache's disk tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DiskCache {
    /// A directory only the gateway uses (created with mode 0700).
    pub path: PathBuf,
    #[serde(default = "default_disk_cache")]
    pub max_bytes: u64,
}

fn default_disk_cache() -> u64 {
    1024 * 1024 * 1024
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            memory_bytes: default_cache_memory(),
            max_object_bytes: default_cache_object(),
            disk: None,
        }
    }
}

fn default_cache_memory() -> u64 {
    64 * 1024 * 1024
}

fn default_cache_object() -> u64 {
    8 * 1024 * 1024
}

/// How a route uses the cache. Only `GET` and `HEAD` requests without
/// `Authorization` or `Range` are answered from it; only responses that
/// allow shared caching (no `private`, `no-store`, `no-cache` or
/// `Set-Cookie`, a known freshness) are stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CachePolicy {
    /// Bypass rules for an application, added to the lists below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<CachePreset>,
    /// Freshness for responses that state none (`0`: such responses are
    /// not stored).
    #[serde(default)]
    pub default_ttl_seconds: u32,
    /// Upper bound on any freshness.
    #[serde(default = "default_cache_max_ttl")]
    pub max_ttl_seconds: u32,
    /// Serve a stale response while it is refreshed in the background,
    /// when the response does not say (`stale-while-revalidate`).
    #[serde(default)]
    pub stale_while_revalidate_seconds: u32,
    /// Serve a stale response when the upstream fails, when the response
    /// does not say (`stale-if-error`).
    #[serde(default)]
    pub stale_if_error_seconds: u32,
    /// Requests with a cookie whose name starts with one of these bypass
    /// the cache. Without a list (and without a preset) any cookie does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_cookies: Option<Vec<String>>,
    /// Request headers that carry a caller's credential: a request with
    /// one of them bypasses the cache, as one with `Authorization` does
    /// (its answer is neither stored nor served from the shared cache).
    /// Absent: [`CREDENTIAL_HEADERS`]. A list replaces the built-in names
    /// (an empty one switches the rule off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_headers: Option<Vec<String>>,
    /// Path prefixes that bypass the cache.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_paths: Vec<String>,
    /// Query parameter names that make a request bypass the cache.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_query: Vec<String>,
    /// Query parameter names left out of the cache key (the upstream still
    /// receives them), so tracking links share one entry. A trailing `*`
    /// makes an entry a name prefix (`utm_*`). Added to the preset's list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_query: Vec<String>,
    /// Keep separate entries for mobile and desktop browsers (by
    /// `User-Agent`), for sites that render differently for each.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vary_device: bool,
    /// Also keep pages of visitors with a bypass cookie (logged-in users)
    /// in a private tier: memory only, one entry set per visitor (keyed by
    /// all their cookies), and only for responses that say so with
    /// `X-Ployrix-Cache-Control: private, max-age=N`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub private: bool,
    /// Upper bound on the `max-age` of a private entry.
    #[serde(
        default = "default_private_max_ttl",
        skip_serializing_if = "is_default_private_ttl"
    )]
    pub private_max_ttl_seconds: u32,
    /// Purge by URL or tag from the upstream (`X-Ployrix-Cache-Purge`) marks
    /// pages stale instead of removing them: the next visitor gets the old
    /// page at once and the gateway refreshes it in the background (and
    /// right away, for up to 64 pages). `*`, `private` and `user-<id>`
    /// items and the private tier are always removed. Absent: on with a
    /// preset, off without; an explicit `false` always wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_purge: Option<bool>,
    /// Pages the gateway fetches itself so visitors find them cached: after
    /// start, after this rule changes and after a purge of everything.
    /// Absent: a preset warms `/` and `/wp-sitemap.xml`; none without one.
    /// An empty `paths` with no `sitemap` switches it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm: Option<CacheWarm>,
}

/// Request headers that keep a request out of the shared cache when a
/// route's `cache.bypass_headers` is absent: the usual places of a
/// credential other than `Authorization` and cookies.
pub const CREDENTIAL_HEADERS: [&str; 6] = [
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
    "proxy-authorization",
];

/// What the gateway warms a cached route with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CacheWarm {
    /// Absolute paths (with an optional query), at most 64.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// A sitemap (or sitemap index) of the route's own site, as a path such
    /// as `/wp-sitemap.xml`; its `<loc>` URLs on the route's host are warmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sitemap: Option<String>,
    /// Most pages warmed per run (default 200, at most 2000).
    #[serde(default = "default_warm_urls")]
    pub max_urls: u32,
    /// Requests at once (default 2, at most 8).
    #[serde(default = "default_warm_concurrency")]
    pub concurrency: u32,
}

fn default_warm_urls() -> u32 {
    200
}

fn default_warm_concurrency() -> u32 {
    2
}

impl CachePolicy {
    /// The request headers that keep a request out of the shared cache:
    /// the route's list, or the built-in names.
    pub fn bypass_header_names(&self) -> impl Iterator<Item = &str> {
        let (own, built_in) = match &self.bypass_headers {
            Some(list) => (list.as_slice(), &[][..]),
            None => (&[][..], &CREDENTIAL_HEADERS[..]),
        };
        own.iter()
            .map(String::as_str)
            .chain(built_in.iter().copied())
    }

    /// Whether upstream URL and tag purges mark entries stale.
    pub fn soft_purge_on(&self) -> bool {
        self.soft_purge.unwrap_or(self.preset.is_some())
    }

    /// The warm-up in force: the configured one, or a preset's default.
    pub fn warm_plan(&self) -> Option<CacheWarm> {
        let w = match (&self.warm, self.preset) {
            (Some(w), _) => w.clone(),
            (None, Some(_)) => CacheWarm {
                paths: vec!["/".into()],
                sitemap: Some("/wp-sitemap.xml".into()),
                max_urls: default_warm_urls(),
                concurrency: default_warm_concurrency(),
            },
            (None, None) => return None,
        };
        (!w.paths.is_empty() || w.sitemap.is_some()).then_some(w)
    }
}

fn default_private_max_ttl() -> u32 {
    600
}

/// A character of a header name as `bypass_headers` takes them.
fn is_header_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_default_private_ttl(v: &u32) -> bool {
    *v == 600
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            preset: None,
            default_ttl_seconds: 0,
            max_ttl_seconds: default_cache_max_ttl(),
            stale_while_revalidate_seconds: 0,
            stale_if_error_seconds: 0,
            bypass_cookies: None,
            bypass_headers: None,
            bypass_paths: Vec::new(),
            bypass_query: Vec::new(),
            ignore_query: Vec::new(),
            vary_device: false,
            private: false,
            private_max_ttl_seconds: default_private_max_ttl(),
            soft_purge: None,
            warm: None,
        }
    }
}

/// A path a warm-up may fetch: absolute, no scheme or host, no spaces, and
/// one the gateway would accept from a visitor (no `..`, encoded slash,
/// backslash or NUL, no `//`).
fn warm_path_ok(p: &str) -> bool {
    let path = p.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    p.starts_with('/')
        && !path.contains("//")
        && !path.contains('\\')
        && p.len() <= 2_048
        && p.bytes().all(|b| b.is_ascii_graphic())
        && !p.contains('#')
        && !["%2f", "%5c", "%00"].iter().any(|e| lower.contains(e))
        && !lower
            .split('/')
            .any(|seg| matches!(seg, "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."))
}

fn default_cache_max_ttl() -> u32 {
    86_400
}

/// A browser cache policy (route `middlewares.browser_cache`): the
/// `Cache-Control` and `Expires` a static asset gets when its response has
/// no caching policy of its own. See CONFIGURATION.md for the exact rules;
/// in short:
///
/// - only `GET`/`HEAD` answered with 200 or 206 (and the gateway's own 304s
///   for files and cached pages) are considered;
/// - the asset class must agree twice: the path's extension *and* the
///   response's `Content-Type` (HTML, JSON and anything else unlisted is
///   never touched);
/// - versioned assets (a content hash in the file name, or a listed
///   version query parameter) get `max-age` of `versioned_ttl_seconds` and
///   `immutable`; others get `ttl_seconds` (or the class's own);
/// - a response that sets a cookie or varies by cookie or authorization is
///   never touched; a request with credentials (or a cookie listed in
///   `private_cookies`) gets `private` instead of `public`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BrowserCache {
    /// Defaults for an application; fields set here override the preset's
    /// values, lists are added to the preset's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<BrowserCachePreset>,
    /// `max-age` of unversioned assets. Default 2592000 (30 days); `0`
    /// leaves unversioned assets alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    /// `max-age` of versioned assets, sent with `immutable`. Default
    /// 31536000 (365 days).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioned_ttl_seconds: Option<u32>,
    /// `max-age` of unversioned assets of one class, instead of
    /// `ttl_seconds` (`0` leaves that class's unversioned assets alone).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub class_ttl_seconds: BTreeMap<AssetClass, u32>,
    /// Classes the policy covers. Empty: all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<AssetClass>,
    /// Query parameters that version an asset (`ver` for WordPress:
    /// `style.css?ver=6.4.2`). A request with one of them, holding 1 to 64
    /// characters of `A-Z a-z 0-9 . _ -`, counts as versioned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_query: Vec<String>,
    /// Path prefixes the policy is limited to. Empty: every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Path prefixes the policy never touches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    /// Query parameter names that make the policy leave a request alone
    /// (`preview`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_query: Vec<String>,
    /// Cookie name prefixes that mark a visitor as signed in: such
    /// requests get `private` instead of `public`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_cookies: Vec<String>,
    /// What to do with a response that has its own policy.
    #[serde(default, skip_serializing_if = "BrowserCacheMode::is_keep")]
    pub mode: BrowserCacheMode,
    /// Say what the policy did in `X-Ployrix-Browser-Cache` (`immutable`,
    /// `ttl`, `upstream`, `bypass`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub debug_header: bool,
}

/// What a [`BrowserCache`] does with a response that has its own caching
/// policy (`Cache-Control`, `Expires` or `Pragma`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BrowserCacheMode {
    /// Keep it, whatever it says.
    #[default]
    Keep,
    /// Replace it, unless it says `no-store` or `private` (those always
    /// stay).
    Override,
}

impl BrowserCacheMode {
    pub fn is_keep(&self) -> bool {
        *self == Self::Keep
    }
}

/// Applications with known asset layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BrowserCachePreset {
    /// Every static asset class on every path, 30 days; content-hashed
    /// file names a year.
    Static,
    /// Static files under `/wp-content` and `/wp-includes` only, with
    /// `?ver=` counted as a version; admin, login, REST and previews are
    /// never touched and signed-in visitors get `private`.
    Wordpress,
}

/// A static asset class, decided by extension and `Content-Type` together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AssetClass {
    /// `.css` as `text/css`.
    Css,
    /// `.js`, `.mjs` as JavaScript.
    Js,
    /// `.woff`, `.woff2`, `.ttf`, `.otf`, `.eot` as fonts.
    Font,
    /// `.png`, `.jpg`, `.jpeg`, `.gif`, `.svg`, `.webp`, `.avif`, `.ico`,
    /// `.bmp` as images.
    Image,
    /// Audio and video (`.mp4`, `.webm`, `.ogv`, `.mp3`, `.ogg`, `.oga`,
    /// `.wav`, `.m4a`, `.flac`, `.aac`).
    Media,
    /// `.wasm`, `.webmanifest` and source maps (`.map` as JSON).
    Other,
}

impl AssetClass {
    pub const ALL: [AssetClass; 6] = [
        AssetClass::Css,
        AssetClass::Js,
        AssetClass::Font,
        AssetClass::Image,
        AssetClass::Media,
        AssetClass::Other,
    ];

    /// The name used in documents.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Css => "css",
            Self::Js => "js",
            Self::Font => "font",
            Self::Image => "image",
            Self::Media => "media",
            Self::Other => "other",
        }
    }

    /// The class of a file extension (any case), if it is a static asset.
    pub fn of_extension(ext: &str) -> Option<Self> {
        let mut buf = [0u8; 12];
        let e = ext.as_bytes();
        if e.len() > buf.len() {
            return None;
        }
        buf[..e.len()].copy_from_slice(e);
        buf[..e.len()].make_ascii_lowercase();
        Some(match &buf[..e.len()] {
            b"css" => Self::Css,
            b"js" | b"mjs" => Self::Js,
            b"woff" | b"woff2" | b"ttf" | b"otf" | b"eot" => Self::Font,
            b"png" | b"jpg" | b"jpeg" | b"gif" | b"svg" | b"webp" | b"avif" | b"ico" | b"bmp" => {
                Self::Image
            }
            b"mp4" | b"webm" | b"ogv" | b"mp3" | b"ogg" | b"oga" | b"wav" | b"m4a" | b"flac"
            | b"aac" => Self::Media,
            b"wasm" | b"webmanifest" | b"map" => Self::Other,
            _ => return None,
        })
    }

    /// Whether a `Content-Type` (parameters ignored, any case) is one this
    /// class is served as. `ext` is the extension the class came from
    /// (source maps are JSON, which no other extension may claim).
    pub fn admits_media_type(self, content_type: &str, ext: &str) -> bool {
        let essence = content_type.split(';').next().unwrap_or("").trim();
        let is = |m: &str| essence.eq_ignore_ascii_case(m);
        let any = |ms: &[&str]| ms.iter().any(|m| is(m));
        match self {
            Self::Css => is("text/css"),
            Self::Js => any(&[
                "text/javascript",
                "application/javascript",
                "application/x-javascript",
                "application/ecmascript",
                "text/ecmascript",
            ]),
            Self::Font => {
                any(&[
                    "application/font-woff",
                    "application/font-woff2",
                    "application/x-font-woff",
                    "application/x-font-ttf",
                    "application/x-font-otf",
                    "application/x-font-opentype",
                    "application/font-sfnt",
                    "application/vnd.ms-fontobject",
                ]) || prefix_ci(essence, "font/")
            }
            Self::Image => any(&[
                "image/png",
                "image/jpeg",
                "image/gif",
                "image/svg+xml",
                "image/webp",
                "image/avif",
                "image/x-icon",
                "image/vnd.microsoft.icon",
                "image/bmp",
            ]),
            Self::Media => prefix_ci(essence, "audio/") || prefix_ci(essence, "video/"),
            Self::Other => {
                any(&["application/wasm", "application/manifest+json"])
                    || (ext.eq_ignore_ascii_case("map") && is("application/json"))
            }
        }
    }
}

fn prefix_ci(s: &str, prefix: &str) -> bool {
    s.len() > prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Default `max-age` of unversioned assets (30 days).
pub const BROWSER_CACHE_TTL: u32 = 2_592_000;
/// Default `max-age` of versioned assets (365 days), also the most any
/// browser cache TTL may be.
pub const BROWSER_CACHE_VERSIONED_TTL: u32 = 31_536_000;

/// A [`BrowserCache`] with its preset applied: what the gateway compiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBrowserCache {
    pub ttl_seconds: u32,
    pub versioned_ttl_seconds: u32,
    /// Unversioned `max-age` per class, in [`AssetClass::ALL`] order;
    /// `None`: the class is not covered.
    pub class_ttl: [Option<u32>; 6],
    pub version_query: Vec<String>,
    pub paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub bypass_query: Vec<String>,
    pub private_cookies: Vec<String>,
    pub mode: BrowserCacheMode,
    pub debug_header: bool,
}

impl BrowserCachePreset {
    /// (paths, exclude_paths, version_query, bypass_query, private_cookies).
    #[allow(clippy::type_complexity)]
    pub fn rules(
        self,
    ) -> (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) {
        match self {
            Self::Static => (&[], &[], &[], &[], &[]),
            Self::Wordpress => (
                &["/wp-content", "/wp-includes"],
                // Under the two prefixes nothing of these lives, but a
                // plugin could route them there; listed so no future
                // change of `paths` can reach them.
                &[
                    "/wp-admin",
                    "/wp-login.php",
                    "/wp-json",
                    "/xmlrpc.php",
                    "/wp-cron.php",
                    "/wp-comments-post.php",
                ],
                &["ver"],
                &[
                    "preview",
                    "preview_id",
                    "preview_nonce",
                    "customize_changeset_uuid",
                ],
                &[
                    "wordpress_logged_in_",
                    "wordpress_sec_",
                    "wp-postpass_",
                    "comment_author_",
                    "wordpress_no_cache",
                    "woocommerce_items_in_cart",
                    "woocommerce_cart_hash",
                    "wp_woocommerce_session_",
                ],
            ),
        }
    }
}

impl BrowserCache {
    /// The policy with its preset applied (lists merged, duplicates
    /// dropped; values set here win over the preset's).
    pub fn resolve(&self) -> ResolvedBrowserCache {
        let (paths, exclude, version, bypass, cookies) = self
            .preset
            .map(BrowserCachePreset::rules)
            .unwrap_or((&[], &[], &[], &[], &[]));
        let merge = |base: &[&str], own: &[String]| {
            let mut out: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
            for s in own {
                if !out.contains(s) {
                    out.push(s.clone());
                }
            }
            out
        };
        let ttl = self.ttl_seconds.unwrap_or(BROWSER_CACHE_TTL);
        let mut class_ttl = [None; 6];
        for (i, c) in AssetClass::ALL.iter().enumerate() {
            if self.classes.is_empty() || self.classes.contains(c) {
                class_ttl[i] = Some(self.class_ttl_seconds.get(c).copied().unwrap_or(ttl));
            }
        }
        ResolvedBrowserCache {
            ttl_seconds: ttl,
            versioned_ttl_seconds: self
                .versioned_ttl_seconds
                .unwrap_or(BROWSER_CACHE_VERSIONED_TTL),
            class_ttl,
            version_query: merge(version, &self.version_query),
            paths: merge(paths, &self.paths),
            exclude_paths: merge(exclude, &self.exclude_paths),
            bypass_query: merge(bypass, &self.bypass_query),
            private_cookies: merge(cookies, &self.private_cookies),
            mode: self.mode,
            debug_header: self.debug_header,
        }
    }
}

/// Bypass rules for common applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CachePreset {
    /// Logged-in users, previews, admin, login, REST and cron bypass.
    Wordpress,
    /// WordPress plus carts, checkout, accounts and store sessions.
    Woocommerce,
}

impl CachePreset {
    /// (cookie name prefixes, path prefixes, query parameters).
    pub fn rules(
        self,
    ) -> (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) {
        const WP_COOKIES: [&str; 5] = [
            "wordpress_logged_in_",
            "wordpress_sec_",
            "wp-postpass_",
            "comment_author_",
            "wordpress_no_cache",
        ];
        const WP_PATHS: [&str; 6] = [
            "/wp-admin",
            "/wp-login.php",
            "/wp-json",
            "/xmlrpc.php",
            "/wp-cron.php",
            "/wp-comments-post.php",
        ];
        const WP_QUERY: [&str; 2] = ["preview", "s"];
        const WC_COOKIES: [&str; 8] = [
            "wordpress_logged_in_",
            "wordpress_sec_",
            "wp-postpass_",
            "comment_author_",
            "wordpress_no_cache",
            "woocommerce_items_in_cart",
            "woocommerce_cart_hash",
            "wp_woocommerce_session_",
        ];
        const WC_PATHS: [&str; 10] = [
            "/wp-admin",
            "/wp-login.php",
            "/wp-json",
            "/xmlrpc.php",
            "/wp-cron.php",
            "/wp-comments-post.php",
            "/cart",
            "/checkout",
            "/my-account",
            "/wc-api",
        ];
        const WC_QUERY: [&str; 5] = ["preview", "s", "wc-ajax", "add-to-cart", "wc-api"];
        match self {
            Self::Wordpress => (&WP_COOKIES, &WP_PATHS, &WP_QUERY),
            Self::Woocommerce => (&WC_COOKIES, &WC_PATHS, &WC_QUERY),
        }
    }
}

/// Tracking parameters the presets leave out of the cache key.
pub const TRACKING_QUERY: [&str; 14] = [
    "utm_*", "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "dclid", "yclid", "mc_cid",
    "mc_eid", "_ga", "_gl", "igshid", "srsltid",
];

/// Automatic certificates from an ACME certificate authority. The default
/// challenge is HTTP-01, answered on the gateway's `http` listeners.
/// Wildcard names need the `dns-01` challenge, with a `dns_hook` or a
/// `dns_provider` to publish the TXT records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// The CA's directory URL (`https://`), for example Let's Encrypt's
    /// `https://acme-v02.api.letsencrypt.org/directory`.
    pub directory_url: String,
    /// Must be true: the operator agrees to the CA's terms of service.
    pub agree_to_terms: bool,
    /// Account contacts, `mailto:` URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
    /// Absolute directory for the account key and issued certificates
    /// (created with owner-only permissions).
    pub storage_dir: PathBuf,
    /// PEM file of the roots trusted for the CA's own HTTPS endpoint (a
    /// private CA): every certificate in it, and with it only those. The
    /// system roots are used when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    /// Renew when the certificate expires within this many days.
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
    /// Where DNS-01 TXT records are published (needed by `dns-01`
    /// certificates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_hook: Option<DnsHook>,
    /// A DNS provider's API the gateway calls itself to publish DNS-01
    /// records (instead of `dns_hook`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsProvider>,
    #[serde(default)]
    pub certificates: Vec<AcmeCertificate>,
}

/// DNS APIs the gateway can publish DNS-01 records through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    /// Cloudflare's API v4 with an API token (permissions: Zone:Read and
    /// DNS:Edit on the zones concerned).
    Cloudflare,
    /// DigitalOcean's API v2 with a personal access token (domain read
    /// and write).
    Digitalocean,
    /// Hetzner's Cloud API (DNS in Hetzner Console) with a project API
    /// token (read and write).
    Hetzner,
    /// deSEC with an API token.
    Desec,
    /// Gandi LiveDNS v5 with a personal access token (manage domain
    /// technical configurations).
    Gandi,
    /// Vultr's API v2 with an API key.
    Vultr,
    /// Linode (Akamai) API v4 with a personal access token (Domains read
    /// and write). Linode publishes zone changes every few minutes: give
    /// a `propagation_check`.
    Linode,
    /// Porkbun's API v3; the file holds `API_KEY:SECRET_API_KEY`.
    Porkbun,
    /// Hostinger's DNS API v1 with an API token. Hostinger tokens carry
    /// every permission of the user who made them (no scopes): make one
    /// with an expiry, as a user given access to the domain only.
    Hostinger,
    /// Amazon Route 53; the file holds `ACCESS_KEY_ID:SECRET_ACCESS_KEY`
    /// of a user allowed `route53:ListHostedZonesByName`,
    /// `route53:ListResourceRecordSets`, `route53:ChangeResourceRecordSets`
    /// and `route53:GetChange`.
    Route53,
    /// Any name server that takes signed updates (RFC 2136 with TSIG), at
    /// `server`: BIND, Knot, PowerDNS and others. The file holds the key as
    /// `tsig-keygen` writes it, or `ALGORITHM:NAME:SECRET`; `hmac-sha256`,
    /// `hmac-sha384` or `hmac-sha512`.
    Rfc2136,
    /// An acme-dns server at `api_url`, which each name's `_acme-challenge`
    /// record leads to with a CNAME: for providers without an API. The file
    /// holds the JSON answer of its `POST /register`, or an object of such
    /// answers by domain.
    AcmeDns,
}

impl DnsProviderKind {
    /// The provider's name in messages.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::Digitalocean => "DigitalOcean",
            Self::Hetzner => "Hetzner",
            Self::Desec => "deSEC",
            Self::Gandi => "Gandi",
            Self::Vultr => "Vultr",
            Self::Linode => "Linode",
            Self::Porkbun => "Porkbun",
            Self::Hostinger => "Hostinger",
            Self::Route53 => "Route 53",
            Self::Rfc2136 => "RFC 2136",
            Self::AcmeDns => "acme-dns",
        }
    }
}

/// A DNS provider's API, called by the gateway (`acme.dns_provider`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DnsProvider {
    pub provider: DnsProviderKind,
    /// Absolute path of a file holding the API token; read for every call.
    pub api_token_file: PathBuf,
    /// Cloudflare only: the zone's id; found from the record's name when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// The zone (its apex name, e.g. `example.com`) that holds the
    /// records; found from the record's name through the API when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// `rfc2136` only: the name server that takes the updates, `host`,
    /// `host:port` or an address (port 53).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The API's base URL (default: the provider's public API, if it has
    /// one); `https://`, or `http://` to a loopback address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    /// As in `dns_hook`.
    #[serde(default = "default_propagation_seconds")]
    pub propagation_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation_check: Option<PropagationCheck>,
}

/// Host and port of [`DnsProvider::server`]: `ns1.example.com`,
/// `ns1.example.com:5353`, `192.0.2.1` or `[2001:db8::1]:53`.
pub fn dns_server(s: &str) -> Option<(&str, u16)> {
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return (!ip.is_unspecified()).then_some((s, 53));
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p > 0)?),
        None => (s, 53),
    };
    if let Some(v6) = host.strip_prefix('[') {
        let v6 = v6.strip_suffix(']')?;
        let ip: std::net::Ipv6Addr = v6.parse().ok()?;
        return (!ip.is_unspecified()).then_some((v6, port));
    }
    let ok = match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => !ip.is_unspecified(),
        Err(_) => !host.contains('*') && check_host_pattern(host).is_ok(),
    };
    ok.then_some((host, port))
}

/// An HTTP endpoint that publishes DNS-01 records, in the form of lego's
/// `httpreq` provider (the endpoint Ployrix serves for Traefik today):
/// `POST <endpoint>/present` and `POST <endpoint>/cleanup` with the JSON
/// body `{"fqdn": "_acme-challenge.<name>.", "value": "<digest>"}` and
/// HTTP basic authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DnsHook {
    /// `http://` or `https://` base URL without credentials.
    pub endpoint: String,
    pub username: String,
    /// Absolute path of a file holding the password; read for every call,
    /// so a rotated password needs no reload.
    pub password_file: PathBuf,
    /// Wait after publishing before asking the CA to validate; with
    /// `propagation_check`, the longest wait for the records to show.
    #[serde(default = "default_propagation_seconds")]
    pub propagation_seconds: u32,
    /// Look the records up on the zone's authoritative nameservers before
    /// asking the CA to validate, instead of a fixed wait (feature
    /// `dns-check`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation_check: Option<PropagationCheck>,
}

/// Most resolvers or nameservers a [`PropagationCheck`] names.
pub const MAX_CHECK_SERVERS: usize = 8;

/// Where the DNS-01 records are looked up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PropagationCheck {
    /// Recursive resolvers that find a record's zone and its nameservers
    /// (`ip:port`); empty: the `nameserver` lines of `/etc/resolv.conf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<std::net::SocketAddr>,
    /// Ask these (`ip:port`) instead of the zone's own nameservers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<std::net::SocketAddr>,
    /// The port of the zone's nameservers (53).
    #[serde(default = "default_dns_port")]
    pub nameserver_port: u16,
}

fn default_dns_port() -> u16 {
    53
}

impl Default for PropagationCheck {
    fn default() -> Self {
        Self {
            resolvers: Vec::new(),
            nameservers: Vec::new(),
            nameserver_port: default_dns_port(),
        }
    }
}

fn default_propagation_seconds() -> u32 {
    10
}

/// How the CA validates control of a certificate's names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AcmeChallenge {
    /// A file served on the gateway's `http` listeners (no wildcards).
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    /// A TXT record published through `acme.dns_hook` or
    /// `acme.dns_provider` (wildcards allowed).
    #[serde(rename = "dns-01")]
    Dns01,
    /// A handshake answered on the gateway's TLS port, for hosts whose port
    /// 80 the CA cannot reach (no wildcards).
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
}

fn default_renew_before_days() -> u32 {
    30
}

/// One certificate to obtain, for every listed host name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AcmeCertificate {
    pub name: String,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub challenge: AcmeChallenge,
}

/// How target names (`app:8080`) are turned into addresses. Names are
/// resolved by the control path when a document is applied and again every
/// `refresh_ms`; requests only ever see the resolved addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Resolver {
    #[serde(default = "default_resolve_refresh_ms")]
    pub refresh_ms: u64,
    #[serde(default = "default_resolve_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            refresh_ms: default_resolve_refresh_ms(),
            timeout_ms: default_resolve_timeout_ms(),
        }
    }
}

fn default_resolve_refresh_ms() -> u64 {
    5_000
}
fn default_resolve_timeout_ms() -> u64 {
    2_000
}

/// A socket the data plane accepts connections on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub address: SocketAddr,
    pub protocol: ListenerProtocol,
    /// Peers (addresses or CIDR ranges) whose `X-Forwarded-*` headers are
    /// believed and, with `proxy_protocol`, whose PROXY header names the
    /// client. Empty: nobody is trusted. A range that covers every
    /// address, or most of them (an IPv4 prefix shorter than 8, an IPv6
    /// prefix shorter than 7; `0.0.0.0/0`, `::/0`), is refused unless
    /// `trust_all_peers` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
    /// Says that `trusted_proxies` is meant to cover every address:
    /// whoever connects then chooses the client address the gateway sees
    /// (rate limits, IP rules, logs and what backends are told). Only for
    /// a listener that nothing but the proxy in front can reach. Refused
    /// when no entry is that wide.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trust_all_peers: bool,
    /// Accept a PROXY protocol v1 or v2 header from trusted peers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_protocol: bool,
    /// Also serve HTTP/3 over QUIC on the same UDP port (https listeners,
    /// gateways built with the `http3` feature). HTTPS responses on TCP
    /// advertise it with `Alt-Svc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<Http3>,
    /// Set (never read from a document) when the gateway serves a stored
    /// document with this listener's over-wide `trusted_proxies` cleared
    /// ([`GatewayConfig::leave_out_unbuilt`]): the real client address is
    /// then unknown, so a route with an address-based allow rule answers
    /// 403 on this listener.
    #[serde(skip)]
    pub client_address_unknown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Http3 {
    /// The UDP port clients reach, when it differs from the listener's
    /// (port mapping in front of the gateway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_port: Option<u16>,
}

impl Listener {
    /// A listener with no trusted proxies.
    pub fn new(name: impl Into<String>, address: SocketAddr, protocol: ListenerProtocol) -> Self {
        Self {
            name: name.into(),
            address,
            protocol,
            trusted_proxies: Vec::new(),
            trust_all_peers: false,
            proxy_protocol: false,
            http3: None,
            client_address_unknown: false,
        }
    }
}

/// Whether a `trusted_proxies` range of this prefix length covers every
/// address or most of them: wider than any private or provider range
/// (`10.0.0.0/8`, `fc00::/7`), as `0.0.0.0/0` and `::/0` are.
pub fn trusts_nearly_everyone(network: std::net::IpAddr, prefix: u8) -> bool {
    match network {
        std::net::IpAddr::V4(_) => prefix < 8,
        std::net::IpAddr::V6(_) => prefix < 7,
    }
}

/// Whether `trusted_proxies` ranges that each pass
/// [`trusts_nearly_everyone`] are still a statement about most peers when
/// taken together: a sixteenth of all IPv4 or of all IPv6 addresses (as
/// much as a `/4`, sixteen `/8`s; every private, carrier and provider
/// range together is far below that, and a listener holds at most
/// [`bounds::MAX_TRUSTED_PROXIES`] entries). The sizes are added up,
/// ranges that overlap counted twice, which only errs towards asking for
/// `trust_all_peers`.
pub fn trust_nearly_everyone_together(
    ranges: impl IntoIterator<Item = (std::net::IpAddr, u8)>,
) -> bool {
    let (mut v4, mut v6) = (0u64, 0u128);
    for (network, prefix) in ranges {
        match network {
            std::net::IpAddr::V4(_) => {
                v4 = v4.saturating_add(1u64 << 32u32.saturating_sub(prefix.into()));
            }
            std::net::IpAddr::V6(_) => {
                v6 = v6.saturating_add(
                    1u128
                        .checked_shl(128u32.saturating_sub(prefix.into()))
                        .unwrap_or(u128::MAX),
                );
            }
        }
    }
    v4 >= 1 << 28 || v6 >= 1 << 124
}

/// Whether a listener without `trust_all_peers` trusts every peer or most
/// of them through its `trusted_proxies`, in one range
/// ([`trusts_nearly_everyone`]) or in several together
/// ([`trust_nearly_everyone_together`]): both are refused for new writes.
pub(crate) fn trusts_nearly_everyone_unsaid(l: &Listener) -> bool {
    if l.trust_all_peers {
        return false;
    }
    let mut narrow = Vec::new();
    for e in &l.trusted_proxies {
        match parse_cidr(e) {
            Ok((network, prefix)) if trusts_nearly_everyone(network, prefix) => return true,
            Ok(range) => narrow.push(range),
            Err(_) => {}
        }
    }
    trust_nearly_everyone_together(narrow)
}

/// Whether `ip` is this machine, a link-local address or a cloud metadata
/// service: loopback, `169.254.0.0/16`, `fe80::/10`, the unspecified
/// addresses, the IPv6 metadata address `fd00:ec2::254`, and
/// `100.100.100.200` (a metadata service outside the link-local range).
/// An IPv6 address that carries one of those IPv4 addresses inside it is
/// judged as that address: IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4
/// `2002::/16` and IPv4-compatible `::a.b.c.d` (a translator on the path
/// would deliver it there).
///
/// This is the one rule for where someone who may edit targets, but is
/// not trusted with this machine, may not send traffic. The panel applies
/// it to what a non-owner writes, the gateway to what a name resolves to;
/// both call this function so the two cannot differ.
pub fn local_or_metadata_address(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn local_v4(v4: Ipv4Addr) -> bool {
        v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            // A metadata service outside the link-local range.
            || v4 == Ipv4Addr::new(100, 100, 100, 200)
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => local_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| {
                let (hi, lo) = (hi.to_be_bytes(), lo.to_be_bytes());
                Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1])
            };
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xffc0) == 0xfe80
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                // NAT64, well-known prefix (RFC 6052).
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && local_v4(embedded(s[6], s[7])))
                // IPv4-compatible (`::a.b.c.d`, deprecated, still parsed).
                || (s[..6] == [0; 6] && local_v4(embedded(s[6], s[7])))
                // 6to4 (RFC 3056): the IPv4 address follows `2002:`.
                || (s[0] == 0x2002 && local_v4(embedded(s[1], s[2])))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    /// Plain HTTP/1.1 (and h2c prior knowledge).
    Http,
    /// TLS with ALPN `h2` and `http/1.1`; certificates chosen by SNI.
    Https,
    /// Raw TCP for `tcp_routes`: bytes are relayed as they are. When a
    /// route on the listener names server names or has `tls`, connections
    /// must start with a TLS ClientHello (or with PostgreSQL's request for
    /// TLS), which picks the route. The TLS is passed on as it is, or ends
    /// at the gateway where the route has `tls`.
    Tcp,
    /// Datagrams for `udp_routes`.
    Udp,
}

/// Sends a connection on a `tcp` listener to an upstream, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TcpRoute {
    pub id: String,
    pub tenant: String,
    /// `tcp` listeners this route is attached to.
    pub listeners: Vec<String>,
    /// TLS server names (exact or `*.` wildcards) read from the ClientHello.
    /// Empty: the listener's catch-all, for connections whose name matches
    /// no route (and every connection on a listener without named routes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sni: Vec<String>,
    /// TLS ends at the gateway, which shows the certificate of the server
    /// name asked for (`certificates`, `acme`) and passes the plain bytes
    /// on; to a target written `https://`, over TLS of its own. Absent: the
    /// client's bytes are passed on as they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TcpTls>,
    /// An upstream of the same tenant.
    pub upstream: String,
    /// Tells the upstream who the client is with a PROXY protocol header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_proxy_protocol: Option<ProxyProtocolVersion>,
    /// Closes the connection after this long without a byte either way.
    #[serde(default = "default_tcp_idle_seconds")]
    pub idle_timeout_seconds: u64,
}

fn default_tcp_idle_seconds() -> u64 {
    3_600
}

/// TLS that ends at the gateway on a TCP route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TcpTls {
    /// Protocol names (ALPN) the application speaks, best first, such as
    /// `postgresql`, `mqtt` or `h2`. A client that offers only others is
    /// refused; one that offers none is served. Empty: none is agreed on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
}

/// Sends the datagrams of a `udp` listener to an upstream and its answers
/// back. A client keeps its target for as long as datagrams go either way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UdpRoute {
    pub id: String,
    pub tenant: String,
    /// `udp` listeners this route is attached to; each has one route.
    pub listeners: Vec<String>,
    /// An upstream of the same tenant.
    pub upstream: String,
    /// Forgets a client after this long without a datagram either way. One
    /// that has not sent again after an answer is forgotten after 30
    /// seconds at most.
    #[serde(default = "default_udp_idle_seconds")]
    pub idle_timeout_seconds: u64,
}

fn default_udp_idle_seconds() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocolVersion {
    V1,
    V2,
}

/// A certificate chain and private key in PEM files. The gateway picks the
/// certificate for a TLS connection by matching SNI against `hosts` (exact
/// names first, then single-label wildcards). When loading, the gateway
/// checks that the certificate is really valid for every listed host and
/// that the key belongs to the certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub name: String,
    /// Host names (or `*.` wildcards) this certificate serves.
    pub hosts: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// When true, this certificate answers handshakes whose SNI matches no
    /// certificate (or that send no SNI). At most one may be the default.
    #[serde(default)]
    pub default: bool,
}

/// A group of interchangeable backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub id: String,
    /// Owner of the upstream. Routes may only send traffic to upstreams of
    /// their own tenant.
    pub tenant: String,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub balancing: Balancing,
    /// What `consistent_hash` keeps on one target.
    #[serde(default, skip_serializing_if = "HashBy::is_client")]
    pub hash_by: HashBy,
    /// Keeps a visitor on one target by a cookie the gateway sets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky: Option<Sticky>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<HealthCheck>,
    /// Ejects a target after consecutive failed requests (circuit breaker).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive_health: Option<PassiveHealth>,
    #[serde(default)]
    pub timeouts: UpstreamTimeouts,
    /// How requests reach the targets. Active health checks always use
    /// HTTP/1.1.
    #[serde(default, skip_serializing_if = "UpstreamProtocol::is_default")]
    pub protocol: UpstreamProtocol,
    /// How to recognize `https://` targets whose certificate the system
    /// does not trust by itself, and what to show them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// An upstream of the same tenant that takes the traffic while no
    /// target of this one may receive it (all unhealthy or ejected). It
    /// cannot have a fallback itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// How many requests (and tcp-route connections) the upstream may have
    /// at once across its targets, and how many may wait (backend
    /// isolation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<UpstreamLimits>,
}

/// Concurrency toward one upstream: requests in flight from when they are
/// sent until their response body is read (upgraded tunnels give the place
/// back at the switch), plus open tcp-route connections. Over the limit a
/// request waits in a bounded queue for at most `queue_timeout_ms` (and
/// never past `timeouts.total_ms`); then 503 with `Retry-After`. Other
/// upstreams are not affected. Unset fields are off (0).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamLimits {
    /// Profile for the fields left unset (beats `limits.protection`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
    /// Requests and connections at once; 0 turns the limit off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    /// Requests that may wait for a place; 0: none wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue: Option<u32>,
    /// Longest wait in the queue (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_timeout_ms: Option<u64>,
}

impl UpstreamLimits {
    /// The limit to enforce for an upstream with these limits (or none)
    /// under the document's profile; `None` when it is off.
    pub fn resolve(own: Option<&Self>, global: Protection) -> Option<Concurrency> {
        let d = Self::default();
        let l = own.unwrap_or(&d);
        resolve(
            l.protection.unwrap_or(global).upstream(),
            l.max_connections,
            l.max_queue,
            l.queue_timeout_ms,
        )
    }
}

/// Explicit fields over the profile's values; `None` when the limit is 0.
fn resolve(
    profile: Option<Concurrency>,
    max: Option<u32>,
    max_queue: Option<u32>,
    queue_timeout_ms: Option<u64>,
) -> Option<Concurrency> {
    let max = max.or(profile.map(|p| p.max)).unwrap_or(0);
    (max > 0).then(|| Concurrency {
        max,
        max_queue: max_queue.or(profile.map(|p| p.max_queue)).unwrap_or(0),
        queue_timeout_ms: queue_timeout_ms
            .or(profile.map(|p| p.queue_timeout_ms))
            .unwrap_or(DEFAULT_QUEUE_TIMEOUT_MS),
    })
}

/// A protection profile: values for the overload limits a document leaves
/// unset. Precedence, highest first: an explicit field (0 turns that limit
/// off), the route's or upstream's `limits.protection`, the global
/// `limits.protection`, then off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// No limits beyond the fields that are set.
    #[default]
    Off,
    /// Static limits sized well above one host's normal load, so they bind
    /// only under overload: route 2048 in flight (queue 256), upstream 1024
    /// (queue 512), tenant 4096, 50,000 connections in total.
    Standard,
    /// `standard` plus memory shedding at its defaults. (Adaptive
    /// concurrency, which learns limits from latency, is later work.)
    Adaptive,
}

impl Protection {
    fn on(self) -> bool {
        self != Self::Off
    }

    /// The route limit this profile gives.
    pub fn route(self) -> Option<Concurrency> {
        self.on().then_some(Concurrency {
            max: 2_048,
            max_queue: 256,
            queue_timeout_ms: DEFAULT_QUEUE_TIMEOUT_MS,
        })
    }

    /// The upstream limit this profile gives.
    pub fn upstream(self) -> Option<Concurrency> {
        self.on().then_some(Concurrency {
            max: 1_024,
            max_queue: 512,
            queue_timeout_ms: DEFAULT_QUEUE_TIMEOUT_MS,
        })
    }

    /// Per-tenant in-flight limit; 0 is none.
    pub fn tenant_in_flight(self) -> u32 {
        if self.on() { 4_096 } else { 0 }
    }

    /// Requests in flight per client; 0 is none.
    pub fn requests_per_client(self) -> u32 {
        if self.on() { 256 } else { 0 }
    }

    /// Connections across all listeners; 0 is none.
    pub fn total_connections(self) -> u32 {
        if self.on() { 50_000 } else { 0 }
    }

    /// Whether memory shedding is on without `limits.memory_shedding`.
    pub fn memory_shedding(self) -> bool {
        self == Self::Adaptive
    }
}

fn is_off(p: &Protection) -> bool {
    *p == Protection::Off
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1 (WebSocket upgrades work).
    #[default]
    Http1,
    /// HTTP/2 without TLS, prior knowledge (gRPC backends). No upgrades.
    H2c,
    /// HTTP/2 over TLS, for `https://` targets (gRPC backends). No
    /// upgrades.
    H2,
}

impl UpstreamProtocol {
    /// Whether requests go out as HTTP/2, with TLS or without.
    pub fn is_h2(self) -> bool {
        matches!(self, Self::H2c | Self::H2)
    }

    pub fn is_default(&self) -> bool {
        *self == Self::Http1
    }
}

/// Passive health: a target whose requests fail `max_failures` times in a
/// row (connection refused or reset, no response headers in time, a broken
/// response) gets no traffic for `ejection_seconds`. Then one trial request
/// is let through: success closes the breaker, failure ejects the target
/// again for twice as long (at most 64 times `ejection_seconds`, capped at
/// one hour). HTTP status codes never count: a 503 from the application is
/// its answer, not a broken target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PassiveHealth {
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    #[serde(default = "default_ejection_seconds")]
    pub ejection_seconds: u64,
}

impl Default for PassiveHealth {
    fn default() -> Self {
        Self {
            max_failures: default_max_failures(),
            ejection_seconds: default_ejection_seconds(),
        }
    }
}

fn default_max_failures() -> u32 {
    5
}
fn default_ejection_seconds() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// `ip:port`, `[ipv6]:port`, `name:port`, `unix:/absolute/path`, or
    /// `https://host:port` for an application reached over TLS (port 443
    /// when left out).
    /// Names are resolved by the control path, never per request.
    pub address: TargetAddress,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

/// Where a target lives: a socket address, a DNS name and port (for
/// example a container name on a Docker network), or a Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetAddress {
    Ip(SocketAddr),
    Name {
        host: String,
        port: u16,
    },
    /// `unix:/absolute/path`: an HTTP server listening on a Unix domain
    /// socket. Only HTTP routes can use it, not `tcp_routes` or
    /// `udp_routes`.
    Unix(PathBuf),
    /// `https://host:port`: reached over TLS, its certificate checked. For
    /// HTTP routes and `tcp_routes` with `tls`.
    Https(HttpsAddress),
}

/// Longest Unix socket path: `sun_path` holds 108 bytes on Linux,
/// including the terminating NUL.
pub const MAX_UNIX_PATH_LEN: usize = 107;

impl TargetAddress {
    /// The port of an IP or named target; `None` for a Unix socket.
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Ip(a) => Some(a.port()),
            Self::Name { port, .. } => Some(*port),
            Self::Https(a) => Some(a.port),
            Self::Unix(_) => None,
        }
    }

    /// The DNS name and port the gateway has to resolve, if any.
    pub fn dns_name(&self) -> Option<(&str, u16)> {
        match self {
            Self::Name { host, port } => Some((host, *port)),
            Self::Https(HttpsAddress {
                host: HttpsHost::Name(host),
                port,
            }) => Some((host, *port)),
            Self::Ip(_) | Self::Unix(_) | Self::Https(_) => None,
        }
    }
}

/// Checks the part of `unix:<path>` after the prefix.
fn parse_unix_path(path: &str) -> Result<PathBuf, String> {
    if !path.starts_with('/') {
        return Err(format!("unix socket path '{path}' must be absolute"));
    }
    if path.len() > MAX_UNIX_PATH_LEN {
        return Err(format!(
            "unix socket path is {} bytes; the limit is {MAX_UNIX_PATH_LEN}",
            path.len()
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("unix socket path contains a control character or NUL".to_owned());
    }
    if path.ends_with('/') {
        return Err(format!("unix socket path '{path}' names a directory"));
    }
    // The Docker API is root on its host: never something to proxy to.
    if path.rsplit('/').next() == Some("docker.sock") {
        return Err(format!(
            "unix socket path '{path}' is the Docker API, which is never an upstream"
        ));
    }
    Ok(PathBuf::from(path))
}

impl From<SocketAddr> for TargetAddress {
    fn from(a: SocketAddr) -> Self {
        Self::Ip(a)
    }
}

impl fmt::Display for TargetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(a) => a.fmt(f),
            Self::Name { host, port } => write!(f, "{host}:{port}"),
            Self::Unix(p) => write!(f, "unix:{}", p.display()),
            Self::Https(a) => a.fmt(f),
        }
    }
}

/// A port written as digits and nothing else. `u16`'s own parser also takes
/// a sign, and `127.0.0.1:+80` is then an address to one reader and a name
/// to another.
fn port_number(text: &str) -> Option<u16> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

/// A host name as the gateway uses it: lower case, without space around it
/// and without the dot of a fully qualified one; an IPv6 address in its one
/// standard spelling (RFC 5952), as they are compared as text.
fn normal_name(host: &str) -> String {
    if let Some(ip) = ipv6_host(host.trim()) {
        return format!("[{ip}]");
    }
    let mut h = host.trim().to_ascii_lowercase();
    if h.ends_with('.') {
        h.pop();
    }
    h
}

impl TargetAddress {
    /// The host and the port the gateway connects to, read the way it does;
    /// `None` for a Unix socket. For whoever has to judge an address.
    pub fn host_and_port(&self) -> Option<(String, u16)> {
        match self {
            Self::Ip(a) => Some((a.ip().to_string(), a.port())),
            Self::Name { host, port } => Some((normal_name(host), *port)),
            Self::Https(a) => Some((
                match &a.host {
                    HttpsHost::Ip(ip) => ip.to_string(),
                    HttpsHost::Name(host) => normal_name(host),
                },
                a.port,
            )),
            Self::Unix(_) => None,
        }
    }
}

impl std::str::FromStr for TargetAddress {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(path) = s.strip_prefix("unix:") {
            return parse_unix_path(path).map(Self::Unix);
        }
        if let Some(rest) = s.strip_prefix("https://") {
            return HttpsAddress::parse(rest).map(Self::Https);
        }
        let shown = without_credentials(s);
        if s.starts_with("http://") {
            return Err(format!(
                "'{shown}': write host:port for an application without TLS, https://host:port for one with it"
            ));
        }
        if s.contains('@') {
            return Err(format!(
                "'{shown}': an address must not hold a user name or password"
            ));
        }
        if let Ok(a) = s.parse::<SocketAddr>() {
            return Ok(Self::Ip(a));
        }
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| format!("'{s}' is not host:port"))?;
        if host.contains(':') || host.starts_with('[') {
            return Err(format!("'{s}': write an IPv6 address as [::1]:8080"));
        }
        let port = port_number(port).ok_or_else(|| format!("'{s}' has an invalid port"))?;
        Ok(Self::Name {
            host: host.to_owned(),
            port,
        })
    }
}

/// JSON Schema of the whole document, for editors. Draft 7: what editors and
/// the panel's completion read (`definitions`, not `$defs`).
#[cfg(feature = "schema")]
pub fn json_schema() -> schemars::Schema {
    schemars::generate::SchemaSettings::draft07()
        .into_generator()
        .into_root_schema_for::<GatewayConfig>()
}

/// Written as one string: `ip:port`, `host:port`, `unix:/path` or
/// `https://host:port`.
#[cfg(feature = "schema")]
impl schemars::JsonSchema for TargetAddress {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "TargetAddress".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "ip:port, host:port, unix:/absolute/path or https://host:port",
            "examples": ["127.0.0.1:8080", "https://app.internal:8443"],
            "type": "string",
        })
    }
}

impl Serialize for TargetAddress {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TargetAddress {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Balancing {
    /// The targets take turns (smooth weighted round robin). With equal
    /// weights a target that is clearly slower than another one, fails, or
    /// has more requests waiting is passed over until it is well again.
    #[default]
    RoundRobin,
    /// The targets take turns whatever their state, as long as they are
    /// available.
    StrictRoundRobin,
    /// The target with the fewest requests in flight relative to its
    /// weight; ties rotate.
    LeastConnections,
    /// Rendezvous (highest random weight) hashing of the client address or
    /// of what `hash_by` names: a client stays on one target while it is
    /// available, and adding or removing a target moves only the clients
    /// that must move. Weights scale each target's share.
    ConsistentHash,
}

/// Active HTTP health check. While an upstream has one, a target receives
/// traffic only after it passed `healthy_threshold` consecutive checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    pub path: String,
    /// Host header sent with the check; defaults to the target address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Port checked instead of the target's (a separate health listener).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_check_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Statuses of a healthy answer, such as `200` or `"2xx, 401"`.
    /// Default: 200 to 399.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_status: Option<Statuses>,
    /// Text a healthy answer has in its first 64 KiB, letter by letter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_body: Option<String>,
}

fn default_interval_ms() -> u64 {
    5_000
}
fn default_check_timeout_ms() -> u64 {
    2_000
}
fn default_healthy_threshold() -> u32 {
    1
}
fn default_unhealthy_threshold() -> u32 {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamTimeouts {
    #[serde(default = "default_connect_ms")]
    pub connect_ms: u64,
    /// Time allowed from sending the request to receiving response headers.
    #[serde(default = "default_response_header_ms")]
    pub response_header_ms: u64,
    /// Longest the gateway waits for the next piece of a response body
    /// from the target once it is ready for more; 0 turns it off. Only the
    /// target's own stall counts: time the gateway spends waiting for a
    /// slow client to read is not measured.
    #[serde(default = "default_response_body_idle_ms")]
    pub response_body_idle_ms: u64,
    /// Budget for one request from when it is handed to the upstream until
    /// response headers, across every attempt (connects, a second attempt,
    /// sending the body, waiting); 0 turns it off. Within it each attempt
    /// keeps its own `connect_ms` and `response_header_ms`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub total_ms: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect_ms: default_connect_ms(),
            response_header_ms: default_response_header_ms(),
            response_body_idle_ms: default_response_body_idle_ms(),
            total_ms: 0,
        }
    }
}

fn default_connect_ms() -> u64 {
    5_000
}
fn default_response_header_ms() -> u64 {
    60_000
}
/// Five minutes: bounds a target that stalls mid-body while leaving room
/// for event streams and long polls that send a heartbeat less often than
/// nginx's 60 s `proxy_read_timeout` would allow.
fn default_response_body_idle_ms() -> u64 {
    300_000
}

/// Matches requests and says what to do with them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: String,
    pub tenant: String,
    /// Listener names this route is attached to.
    pub listeners: Vec<String>,
    /// Exact host names or single-label wildcards (`*.example.com`). `*`
    /// alone matches any host that no exact or wildcard route takes (a
    /// catch-all, as Kubernetes routes without host names are); it has no
    /// owner, so it is the operator's to hand out.
    pub hosts: Vec<String>,
    /// Path prefix on segment boundaries: `/api` matches `/api` and
    /// `/api/x`, not `/apix`. Defaults to `/`.
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
    /// `path_prefix` must equal the whole path, and may end with `/` then.
    /// Exact paths are tried before prefixes of the same priority.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub path_exact: bool,
    /// A regular expression that must also be found in the path, for
    /// example `^/users/[0-9]+/orders$` ([`path_regex`]). Without `^` and
    /// `$` it may match anywhere in it. Among routes of the same priority
    /// it is as specific as the text it begins with after `^`, which may
    /// be of either letter case (`(?i)^/users`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_regex: Option<String>,
    /// Higher wins among routes for the same host kind (see the routing
    /// order in the gateway's ARCHITECTURE.md).
    #[serde(default)]
    pub priority: i32,
    /// Request headers that must all be present with these values. Among
    /// routes with the same host, priority and prefix, one with more header
    /// conditions is tried first; with as many, the one with fewer
    /// expressions among them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderMatch>,
    /// Query parameters that must all be present with exactly these values.
    /// Among routes with the same host, priority, path, methods and number
    /// of header conditions, one with more of them is tried first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<QueryMatch>,
    /// Request methods this route takes (`GET`, `POST`, ...; exact, upper
    /// case after normalizing). Empty: every method. Among routes with the
    /// same host, priority, path and headers, one with methods is tried
    /// first; a request whose method it does not list goes on to the next.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Checks and changes applied to matched requests, in a fixed order:
    /// IP allow list, rate limit, redirect, basic auth, API key or JWT,
    /// then (after the path rewrite) request and response headers.
    #[serde(default, skip_serializing_if = "Middlewares::is_empty")]
    pub middlewares: Middlewares,
    pub action: RouteAction,
    /// Requests go through the web application firewall first (the `waf`
    /// module; needs the top-level `waf` section and a `forward` action).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafPolicy>,
    /// How many requests of this route may be in flight at once, and how
    /// many may wait for a place (overload protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RouteLimits>,
    /// Retries of a forwarded request (off when unset; `forward` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryPolicy>,
    /// A copy of sampled requests to a second upstream, whose answers are
    /// thrown away (off when unset; `forward` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<MirrorPolicy>,
}

impl Route {
    /// What a request of this route goes through, in the order the gateway
    /// runs it, with disabled middlewares marked where they would run.
    pub fn pipeline(&self) -> Vec<PipelineStep> {
        let m = &self.middlewares;
        let mut out = Vec::new();
        let mut push = |phase: Phase, step: &str, disabled: bool| {
            out.push(PipelineStep {
                phase,
                step: step.to_owned(),
                disabled,
            })
        };
        push(Phase::Connection, "request_limits", false);
        let mw = !matches!(self.action, RouteAction::RedirectHttps { .. });
        if mw {
            for s in m.access_order() {
                push(Phase::Access, s.kind().name(), false);
            }
        }
        // Disabled middlewares and the rest of the phases, in phase order.
        let kinds = |phase: Phase| {
            MiddlewareKind::ALL.into_iter().filter(move |k| {
                let p = if *k == MiddlewareKind::RateLimit
                    && !m.rate_limit.is_some_and(|r| r.key.is_ip())
                {
                    Phase::Authorization
                } else {
                    k.phase()
                };
                p == phase
            })
        };
        for phase in [
            Phase::Access,
            Phase::Authentication,
            Phase::Authorization,
            Phase::Limits,
            Phase::Cache,
            Phase::RequestTransform,
            Phase::Upstream,
            Phase::ResponseTransform,
            Phase::Compression,
            Phase::Finish,
        ] {
            if phase == Phase::Authorization && mw && m.api_auth() && m.runs_any_api_auth() {
                push(phase, "scopes", false);
            }
            if phase == Phase::Limits && self.limits.is_some() {
                push(phase, "route_limits", false);
            }
            if phase == Phase::Upstream {
                if self.waf.as_ref().is_some_and(|w| w.is_on()) {
                    push(phase, "waf", false);
                }
                push(phase, self.action.kind(), false);
                if self.retry.is_some() {
                    push(phase, "retry", false);
                }
                if self.mirror.is_some() {
                    push(phase, "mirror", false);
                }
            }
            if mw {
                for k in kinds(phase) {
                    let access = phase == Phase::Access;
                    if m.has(k) && (!m.runs(k) || !access) {
                        push(phase, k.name(), !m.runs(k));
                    }
                }
            }
            if phase == Phase::Finish {
                push(phase, "access_log", false);
            }
        }
        out
    }
}

/// Concurrency of one route. A request holds its place from when it
/// passed the route's checks until its response body is sent (upgraded
/// tunnels give it back at the switch). Over the limit a request waits in
/// a bounded queue for at most `queue_timeout_ms`; with the queue full or
/// the wait over it gets 503 with `Retry-After`. Other routes are not
/// affected. Unset fields are off (0).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RouteLimits {
    /// Profile for the fields left unset (beats `limits.protection`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
    /// Requests in flight at once; 0 turns the limit off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Requests that may wait for a place; 0: none wait (503 at once).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue: Option<u32>,
    /// Longest wait in the queue (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_timeout_ms: Option<u64>,
    /// Largest request body of this route, instead of
    /// `limits.max_request_body_bytes`: larger or smaller; 0 takes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_body_bytes: Option<u64>,
}

/// Retries of a forwarded request. Only requests without a body and with
/// one of `methods` are retried (a body that may have been streamed is never
/// replayed), only before anything of the response reached the client, and
/// only while the route's retry budget allows (retries are at most
/// `budget_percent` of its requests, or `min_retries_per_second`), so a
/// failing upstream does not get its load multiplied. Each retry picks
/// another target when the upstream has one, and the upstream's circuit
/// breaker and concurrency limit apply to every attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    /// Attempts in all, the first included (2-5).
    #[serde(default = "default_retry_attempts")]
    pub attempts: u32,
    /// Methods that may be retried: idempotent ones only (GET, HEAD,
    /// OPTIONS, PUT, DELETE). Default GET, HEAD, OPTIONS.
    #[serde(default = "default_retry_methods")]
    pub methods: Vec<String>,
    /// Retry when the target could not be reached or closed the connection
    /// before answering (default on).
    #[serde(default = "default_true")]
    pub on_connect_failure: bool,
    /// Retry when an attempt gave no response headers within
    /// `per_try_timeout_ms` (needs it).
    #[serde(default)]
    pub on_timeout: bool,
    /// Response statuses that are retried (429 and 500-599 only); the
    /// answer of the last attempt is returned as it is.
    #[serde(default)]
    pub statuses: Vec<u16>,
    /// Longest wait for one attempt's response headers (100-60000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_try_timeout_ms: Option<u64>,
    /// Longest time for all attempts together (100-300000); the upstream's
    /// `timeouts.total_ms`, when shorter, wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Wait before the first retry, doubled for each next one, with jitter
    /// (0-5000, default 25).
    #[serde(default = "default_retry_backoff")]
    pub backoff_ms: u64,
    /// Longest wait between attempts (default 250, at most 10000).
    #[serde(default = "default_retry_max_backoff")]
    pub max_backoff_ms: u64,
    /// Retries allowed per 10 seconds, as a share of the route's requests
    /// (1-100, default 20).
    #[serde(default = "default_retry_budget")]
    pub budget_percent: u32,
    /// Retries always allowed per second, whatever the share (0-1000,
    /// default 3).
    #[serde(default = "default_retry_min")]
    pub min_retries_per_second: u32,
}

fn default_retry_attempts() -> u32 {
    2
}
fn default_retry_methods() -> Vec<String> {
    ["GET", "HEAD", "OPTIONS"].map(String::from).to_vec()
}
fn default_retry_backoff() -> u64 {
    25
}
fn default_retry_max_backoff() -> u64 {
    250
}
fn default_retry_budget() -> u32 {
    20
}
fn default_retry_min() -> u32 {
    3
}

/// Headers never copied to a mirror, whatever the policy says.
pub const MIRROR_ALWAYS_EXCLUDED: [&str; 5] = [
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
];

/// A copy of sampled requests of a route sent to a second upstream of the
/// same tenant, for testing a new version with real traffic. The primary
/// answer is the only one the client sees and is never delayed by the
/// mirror; the mirror's answer is read and thrown away. Copies carry
/// `X-Ployrix-Mirror: 1` and a request that already has it is never
/// mirrored again (no loops). Credentials (`Authorization`, `Cookie`,
/// `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`) are never copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MirrorPolicy {
    /// An upstream of the route's tenant (not the route's own).
    pub upstream: String,
    /// Share of the matching requests copied (1-100).
    pub percent: u32,
    /// Methods copied. Default GET and HEAD; others (writes) need
    /// `allow_writes`.
    #[serde(default = "default_mirror_methods")]
    pub methods: Vec<String>,
    /// Allows methods other than GET, HEAD and OPTIONS: the mirror will
    /// receive writes. Off by default.
    #[serde(default)]
    pub allow_writes: bool,
    /// Copies the request body (at most `max_body_bytes`, known length
    /// only). The primary request's body is then read before it is sent.
    /// Off by default: copies have no body.
    #[serde(default)]
    pub body: bool,
    /// Largest body copied (1-1048576, default 65536); a larger or
    /// unknown-length body is not mirrored.
    #[serde(default = "default_mirror_body")]
    pub max_body_bytes: u64,
    /// Keep the query string in the copy (off by default: it may carry
    /// tokens).
    #[serde(default)]
    pub include_query: bool,
    /// Further request headers not copied (lower case).
    #[serde(default)]
    pub exclude_headers: Vec<String>,
    /// Longest time for one copy (100-30000, default 2000).
    #[serde(default = "default_mirror_timeout")]
    pub timeout_ms: u64,
    /// Copies in flight at once; more are dropped (1-1024, default 32).
    #[serde(default = "default_mirror_in_flight")]
    pub max_in_flight: u32,
}

fn default_mirror_methods() -> Vec<String> {
    ["GET", "HEAD"].map(String::from).to_vec()
}
fn default_mirror_body() -> u64 {
    65_536
}
fn default_mirror_timeout() -> u64 {
    2_000
}
fn default_mirror_in_flight() -> u32 {
    32
}

/// Default wait in a route's or an upstream's queue: long enough to ride
/// out a burst, short enough that a client is not left hanging.
pub const DEFAULT_QUEUE_TIMEOUT_MS: u64 = 1_000;

/// A concurrency limit as the data plane applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Concurrency {
    pub max: u32,
    pub max_queue: u32,
    pub queue_timeout_ms: u64,
}

impl RouteLimits {
    /// The limit to enforce for a route with these limits (or none) under
    /// the document's profile; `None` when it is off.
    pub fn resolve(own: Option<&Self>, global: Protection) -> Option<Concurrency> {
        let d = Self::default();
        let l = own.unwrap_or(&d);
        resolve(
            l.protection.unwrap_or(global).route(),
            l.max_in_flight,
            l.max_queue,
            l.queue_timeout_ms,
        )
    }
}

/// Per-route middlewares, for every action but `redirect_https`; `cache`
/// needs a `forward` or `php` route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, default)]
pub struct Middlewares {
    /// Client addresses or CIDR ranges allowed (`10.0.0.0/8`, `2001:db8::1`);
    /// others get 403. The client is the connection's peer address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_allowlist: Vec<String>,
    /// Client addresses or CIDR ranges refused with 403, the allow list's
    /// among them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_denylist: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<OriginRedirect>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub basic_auth: Vec<BasicAuthUser>,
    /// Set on the request sent upstream; an empty value removes the header,
    /// `+` before the name adds the value to those there. `host` is what the
    /// application is asked for, `host[:port]`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub request_headers: BTreeMap<String, String>,
    /// Set on the response sent to the client; an empty value removes it,
    /// `+` before the name adds the value to those there.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub response_headers: BTreeMap<String, String>,
    /// Compress text-like responses with Zstandard, Brotli or gzip. Off by
    /// default: a page that reflects input next to a secret can leak the
    /// secret through its compressed size (BREACH).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compress: bool,
    /// Answer from and fill the response cache (needs the top-level
    /// `cache`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CachePolicy>,
    /// `Cache-Control` and `Expires` for static assets (CSS, scripts,
    /// fonts, images, media) whose response carries no caching policy of
    /// its own: what browsers keep, separate from the response cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_cache: Option<Box<BrowserCache>>,
    /// Security headers (HSTS, nosniff, ...) added to responses that do
    /// not carry them; beats the document's `security_headers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_headers: Option<SecurityHeaders>,
    /// Allow or block clients by country (needs the top-level `geoip`);
    /// refused clients get 403.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countries: Option<Countries>,
    /// Allow or block clients by the operator of their network (needs
    /// `geoip.asn_database`); refused clients get 403.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<AsnRule>,
    /// Refuse clients that try to log in too often (429 on the login
    /// paths and basic auth for a while).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_guard: Option<LoginGuard>,
    /// The route's own error pages, for the gateway's errors on the route
    /// and (with `intercept_upstream`) for the upstream's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<ErrorPages>,
    /// Require an API key of a consumer (needs the top-level
    /// `api_gateway`); refused requests get 401 or, without a needed
    /// scope, 403.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<Box<ApiKeyAuth>>,
    /// Require a JWT of an `api_gateway.jwt_providers` issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<Box<JwtAuth>>,
    /// Require an opaque OAuth 2.0 access token that an
    /// `api_gateway.introspection_providers` server says is active
    /// (RFC 7662).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection: Option<Box<IntrospectionAuth>>,
    /// Require a browser session of an `api_gateway.oidc_clients` login
    /// (OpenID Connect authorization code with PKCE); visitors without
    /// one are sent to the identity provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Box<OidcAuth>>,
    /// Ask for a name and a password that an
    /// `api_gateway.ldap_directories` directory (Active Directory,
    /// OpenLDAP) says are right.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldap: Option<Box<LdapAuth>>,
    /// Ask an external sign-in service (Authelia, Authentik,
    /// oauth2-proxy, ...) about every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_auth: Option<Box<ForwardAuth>>,
    /// Let in only clients with a certificate of this authority (mutual
    /// TLS; `https` listeners without `http3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<Box<ClientCertificate>>,
    /// Which websites' scripts may read this route's answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<Box<Cors>>,
    /// Request quota on this route, per consumer, instead of the
    /// consumers' and keys' own quotas (an empty one exempts the route).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Box<Quota>>,
    /// The order of the route's access checks, which answer from the
    /// client's address and the request line before anything else runs.
    /// Listed checks run first, in this order; the others follow in the
    /// canonical order (`ip_denylist`, `ip_allowlist`, `countries`, `asn`, `rate_limit`,
    /// `login_guard`, `redirect`). Authentication, authorization, quotas,
    /// limits, the cache, the WAF and the upstream always follow, in a
    /// fixed order no setting changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<AccessStep>,
    /// Middlewares kept in the document but switched off: the route runs
    /// as if they were not set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<MiddlewareKind>,
}

impl Route {
    /// What the route asks of those it lets in, an entry for each rule:
    /// an equal entry of another route asks the same. Limits (rates,
    /// quotas, failed logins) are none: they count, they do not tell who
    /// may come.
    pub fn access_rules(&self) -> Vec<String> {
        fn rule<T: Serialize>(kind: MiddlewareKind, settings: &T) -> String {
            // One that cannot be written down is like no other rule.
            let settings = serde_json::to_value(settings).map_or_else(
                |_| format!("{:p}", std::ptr::from_ref(settings)),
                |mut v| {
                    in_order(&mut v);
                    v.to_string()
                },
            );
            format!("{kind:?} {settings}")
        }
        /// The order of a list (addresses, users, countries) says nothing.
        fn in_order(v: &mut serde_json::Value) {
            match v {
                serde_json::Value::Array(list) => {
                    list.iter_mut().for_each(in_order);
                    list.sort_by_cached_key(ToString::to_string);
                    list.dedup();
                }
                serde_json::Value::Object(o) => o.values_mut().for_each(in_order),
                _ => {}
            }
        }
        let m = &self.middlewares;
        let mut out = Vec::new();
        for kind in MiddlewareKind::ALL {
            if !m.runs(kind) {
                continue;
            }
            out.push(match kind {
                MiddlewareKind::IpDenylist => rule(kind, &m.ip_denylist),
                MiddlewareKind::IpAllowlist => rule(kind, &m.ip_allowlist),
                MiddlewareKind::Countries => rule(kind, &m.countries),
                MiddlewareKind::Asn => rule(kind, &m.asn),
                MiddlewareKind::ClientCertificate => rule(kind, &m.client_certificate),
                MiddlewareKind::BasicAuth => rule(kind, &m.basic_auth),
                MiddlewareKind::ApiKey => rule(kind, &m.api_key),
                MiddlewareKind::Jwt => rule(kind, &m.jwt),
                MiddlewareKind::Introspection => rule(kind, &m.introspection),
                MiddlewareKind::Oidc => rule(kind, &m.oidc),
                MiddlewareKind::Ldap => rule(kind, &m.ldap),
                MiddlewareKind::ForwardAuth => rule(kind, &m.forward_auth),
                MiddlewareKind::RateLimit
                | MiddlewareKind::LoginGuard
                | MiddlewareKind::Redirect
                | MiddlewareKind::Quota
                | MiddlewareKind::Cache
                | MiddlewareKind::RequestHeaders
                | MiddlewareKind::ResponseHeaders
                | MiddlewareKind::SecurityHeaders
                | MiddlewareKind::BrowserCache
                | MiddlewareKind::Compress
                | MiddlewareKind::Errors
                | MiddlewareKind::Cors => continue,
            });
        }
        if let Some(w) = self.waf.as_ref().filter(|w| w.mode == waf::WafMode::Block) {
            // A stricter level asks for all that a lower one does. What a
            // policy leaves out is fitted to one route's application, and
            // is no rule: two of them would refuse everybody.
            out.extend((1..=w.paranoia).map(|level| format!("waf {level}")));
        }
        out
    }
}

/// A check of a route's access phase (see [`Middlewares::order`]). Each
/// one either lets the request on or answers it (403, 429, a redirect)
/// without serving content, so no order can expose what a later phase
/// protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessStep {
    IpDenylist,
    IpAllowlist,
    Countries,
    Asn,
    RateLimit,
    LoginGuard,
    Redirect,
}

impl AccessStep {
    /// The order without an `order` setting.
    pub const CANONICAL: [AccessStep; 7] = [
        AccessStep::IpDenylist,
        AccessStep::IpAllowlist,
        AccessStep::Countries,
        AccessStep::Asn,
        AccessStep::RateLimit,
        AccessStep::LoginGuard,
        AccessStep::Redirect,
    ];

    pub fn kind(self) -> MiddlewareKind {
        match self {
            AccessStep::IpDenylist => MiddlewareKind::IpDenylist,
            AccessStep::IpAllowlist => MiddlewareKind::IpAllowlist,
            AccessStep::Countries => MiddlewareKind::Countries,
            AccessStep::Asn => MiddlewareKind::Asn,
            AccessStep::RateLimit => MiddlewareKind::RateLimit,
            AccessStep::LoginGuard => MiddlewareKind::LoginGuard,
            AccessStep::Redirect => MiddlewareKind::Redirect,
        }
    }
}

/// A route middleware, by its field name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MiddlewareKind {
    IpDenylist,
    IpAllowlist,
    Countries,
    Asn,
    RateLimit,
    LoginGuard,
    Redirect,
    ClientCertificate,
    BasicAuth,
    ApiKey,
    Jwt,
    Introspection,
    Oidc,
    Ldap,
    ForwardAuth,
    Quota,
    Cache,
    RequestHeaders,
    ResponseHeaders,
    SecurityHeaders,
    BrowserCache,
    Compress,
    Errors,
    Cors,
}

impl MiddlewareKind {
    pub const ALL: [MiddlewareKind; 24] = [
        MiddlewareKind::IpDenylist,
        MiddlewareKind::IpAllowlist,
        MiddlewareKind::Countries,
        MiddlewareKind::Asn,
        MiddlewareKind::RateLimit,
        MiddlewareKind::LoginGuard,
        MiddlewareKind::Redirect,
        MiddlewareKind::ClientCertificate,
        MiddlewareKind::BasicAuth,
        MiddlewareKind::ApiKey,
        MiddlewareKind::Jwt,
        MiddlewareKind::Introspection,
        MiddlewareKind::Oidc,
        MiddlewareKind::Ldap,
        MiddlewareKind::ForwardAuth,
        MiddlewareKind::Quota,
        MiddlewareKind::Cache,
        MiddlewareKind::RequestHeaders,
        MiddlewareKind::ResponseHeaders,
        MiddlewareKind::SecurityHeaders,
        MiddlewareKind::BrowserCache,
        MiddlewareKind::Compress,
        MiddlewareKind::Errors,
        MiddlewareKind::Cors,
    ];

    /// The field name in `middlewares`.
    pub fn name(self) -> &'static str {
        match self {
            MiddlewareKind::IpDenylist => "ip_denylist",
            MiddlewareKind::IpAllowlist => "ip_allowlist",
            MiddlewareKind::Countries => "countries",
            MiddlewareKind::Asn => "asn",
            MiddlewareKind::RateLimit => "rate_limit",
            MiddlewareKind::LoginGuard => "login_guard",
            MiddlewareKind::Redirect => "redirect",
            MiddlewareKind::BasicAuth => "basic_auth",
            MiddlewareKind::ApiKey => "api_key",
            MiddlewareKind::Jwt => "jwt",
            MiddlewareKind::Introspection => "introspection",
            MiddlewareKind::Oidc => "oidc",
            MiddlewareKind::Ldap => "ldap",
            MiddlewareKind::ForwardAuth => "forward_auth",
            MiddlewareKind::Quota => "quota",
            MiddlewareKind::Cache => "cache",
            MiddlewareKind::RequestHeaders => "request_headers",
            MiddlewareKind::ResponseHeaders => "response_headers",
            MiddlewareKind::SecurityHeaders => "security_headers",
            MiddlewareKind::BrowserCache => "browser_cache",
            MiddlewareKind::Compress => "compress",
            MiddlewareKind::Errors => "errors",
            MiddlewareKind::ClientCertificate => "client_certificate",
            MiddlewareKind::Cors => "cors",
        }
    }

    /// The phase of the request it runs in (see [`Route::pipeline`]).
    pub fn phase(self) -> Phase {
        match self {
            MiddlewareKind::IpDenylist
            | MiddlewareKind::IpAllowlist
            | MiddlewareKind::Countries
            | MiddlewareKind::Asn
            | MiddlewareKind::RateLimit
            | MiddlewareKind::LoginGuard
            | MiddlewareKind::Redirect => Phase::Access,
            MiddlewareKind::BasicAuth
            | MiddlewareKind::ApiKey
            | MiddlewareKind::Jwt
            | MiddlewareKind::Introspection
            | MiddlewareKind::Oidc
            | MiddlewareKind::Ldap
            | MiddlewareKind::ClientCertificate
            | MiddlewareKind::ForwardAuth => Phase::Authentication,
            MiddlewareKind::Quota => Phase::Authorization,
            MiddlewareKind::Cache => Phase::Cache,
            MiddlewareKind::RequestHeaders => Phase::RequestTransform,
            MiddlewareKind::ResponseHeaders | MiddlewareKind::BrowserCache => {
                Phase::ResponseTransform
            }
            MiddlewareKind::Compress => Phase::Compression,
            MiddlewareKind::SecurityHeaders | MiddlewareKind::Errors | MiddlewareKind::Cors => {
                Phase::Finish
            }
        }
    }
}

/// The phases a request of a route goes through, in this order. Only the
/// checks of [`Phase::Access`] can be reordered (`middlewares.order`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Header and body limits, trusted proxy headers (`X-Forwarded-*` from
    /// `trusted_proxies` only), memory shedding.
    Connection,
    Access,
    Authentication,
    /// Scopes of the authenticated caller, then quotas.
    Authorization,
    /// The route's and the tenant's in-flight limits.
    Limits,
    Cache,
    RequestTransform,
    /// The WAF hop (`waf`), then the action: forward (with `retry` and
    /// `mirror`), static files, PHP, AI, a fixed answer.
    Upstream,
    ResponseTransform,
    Compression,
    /// Error pages and security headers, last so they cover the
    /// gateway's own refusals too; then the access log.
    Finish,
}

/// One entry of a route's effective pipeline (the Route Inspector).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PipelineStep {
    pub phase: Phase,
    /// A middleware's field name, or a fixed stage (`waf`, `limits`,
    /// `forward`, ...).
    pub step: String,
    /// Kept in the document, not run (`middlewares.disabled`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

impl Middlewares {
    /// Whether the middleware is set (whether or not it is disabled).
    pub fn has(&self, k: MiddlewareKind) -> bool {
        match k {
            MiddlewareKind::IpDenylist => !self.ip_denylist.is_empty(),
            MiddlewareKind::IpAllowlist => !self.ip_allowlist.is_empty(),
            MiddlewareKind::Countries => self.countries.is_some(),
            MiddlewareKind::Asn => self.asn.is_some(),
            MiddlewareKind::RateLimit => self.rate_limit.is_some(),
            MiddlewareKind::LoginGuard => self.login_guard.is_some(),
            MiddlewareKind::Redirect => self.redirect.is_some(),
            MiddlewareKind::BasicAuth => !self.basic_auth.is_empty(),
            MiddlewareKind::ApiKey => self.api_key.is_some(),
            MiddlewareKind::Jwt => self.jwt.is_some(),
            MiddlewareKind::Introspection => self.introspection.is_some(),
            MiddlewareKind::Oidc => self.oidc.is_some(),
            MiddlewareKind::Ldap => self.ldap.is_some(),
            MiddlewareKind::ForwardAuth => self.forward_auth.is_some(),
            MiddlewareKind::Quota => self.quota.is_some(),
            MiddlewareKind::Cache => self.cache.is_some(),
            MiddlewareKind::RequestHeaders => !self.request_headers.is_empty(),
            MiddlewareKind::ResponseHeaders => !self.response_headers.is_empty(),
            MiddlewareKind::SecurityHeaders => self.security_headers.is_some(),
            MiddlewareKind::BrowserCache => self.browser_cache.is_some(),
            MiddlewareKind::Compress => self.compress,
            MiddlewareKind::Errors => self.errors.is_some(),
            MiddlewareKind::ClientCertificate => self.client_certificate.is_some(),
            MiddlewareKind::Cors => self.cors.is_some(),
        }
    }

    fn clear(&mut self, k: MiddlewareKind) {
        match k {
            MiddlewareKind::IpDenylist => self.ip_denylist.clear(),
            MiddlewareKind::IpAllowlist => self.ip_allowlist.clear(),
            MiddlewareKind::Countries => self.countries = None,
            MiddlewareKind::Asn => self.asn = None,
            MiddlewareKind::RateLimit => self.rate_limit = None,
            MiddlewareKind::LoginGuard => self.login_guard = None,
            MiddlewareKind::Redirect => self.redirect = None,
            MiddlewareKind::BasicAuth => self.basic_auth.clear(),
            MiddlewareKind::ApiKey => self.api_key = None,
            MiddlewareKind::Jwt => self.jwt = None,
            MiddlewareKind::Introspection => self.introspection = None,
            MiddlewareKind::Oidc => self.oidc = None,
            MiddlewareKind::Ldap => self.ldap = None,
            MiddlewareKind::ForwardAuth => self.forward_auth = None,
            MiddlewareKind::Quota => self.quota = None,
            MiddlewareKind::Cache => self.cache = None,
            MiddlewareKind::RequestHeaders => self.request_headers.clear(),
            MiddlewareKind::ResponseHeaders => self.response_headers.clear(),
            MiddlewareKind::SecurityHeaders => self.security_headers = None,
            MiddlewareKind::BrowserCache => self.browser_cache = None,
            MiddlewareKind::Compress => self.compress = false,
            MiddlewareKind::Errors => self.errors = None,
            MiddlewareKind::ClientCertificate => self.client_certificate = None,
            MiddlewareKind::Cors => self.cors = None,
        }
    }

    /// Whether the middleware is set and not switched off.
    pub fn runs(&self, k: MiddlewareKind) -> bool {
        // See `guard`.
        let always = k == MiddlewareKind::LoginGuard && self.runs_ldap();
        always || (self.has(k) && !self.disabled.contains(&k))
    }

    fn runs_ldap(&self) -> bool {
        self.ldap.is_some() && !self.disabled.contains(&MiddlewareKind::Ldap)
    }

    /// The route's login guard. One that signs visitors in with `ldap`
    /// always has one, as its passwords open more than this route: without
    /// `login_guard`, with that setting's own numbers.
    pub fn guard(&self) -> Option<LoginGuard> {
        self.login_guard
            .clone()
            .or_else(|| self.runs_ldap().then(LoginGuard::default))
    }

    /// The middlewares as the route runs them: disabled ones cleared,
    /// `order` kept only for the checks that remain.
    pub fn effective(&self) -> Middlewares {
        let mut m = self.clone();
        for k in std::mem::take(&mut m.disabled) {
            m.clear(k);
        }
        m.order.retain(|s| self.runs(s.kind()));
        m
    }

    /// Whether the access check runs in the access phase: a rate limit
    /// keyed by consumer or API key counts after authentication instead.
    fn in_access(&self, s: AccessStep) -> bool {
        s != AccessStep::RateLimit || self.rate_limit.is_some_and(|r| r.key.is_ip())
    }

    /// The access checks that run, in the order they run.
    pub fn access_order(&self) -> Vec<AccessStep> {
        let mut out: Vec<AccessStep> = Vec::with_capacity(AccessStep::CANONICAL.len());
        for s in self.order.iter().chain(AccessStep::CANONICAL.iter()) {
            if self.runs(s.kind()) && self.in_access(*s) && !out.contains(s) {
                out.push(*s);
            }
        }
        out
    }

    /// Whether the route authenticates API callers (`api_key`, `jwt`,
    /// `introspection`, `oidc` or `ldap`).
    pub fn api_auth(&self) -> bool {
        self.api_key.is_some()
            || self.jwt.is_some()
            || self.introspection.is_some()
            || self.oidc.is_some()
            || self.ldap.is_some()
    }

    /// What the route's order and switches leave without effect (see
    /// [`GatewayConfig::warnings`]); paths start at `middlewares`.
    pub fn order_warnings(&self) -> Vec<ConfigError> {
        order_warnings(self, "middlewares")
    }

    fn runs_any_api_auth(&self) -> bool {
        [
            MiddlewareKind::ApiKey,
            MiddlewareKind::Jwt,
            MiddlewareKind::Introspection,
            MiddlewareKind::Oidc,
            MiddlewareKind::Ldap,
        ]
        .into_iter()
        .any(|k| self.runs(k))
    }

    /// Whether anything here needs the `api_gateway` module.
    pub fn uses_api_gateway(&self) -> bool {
        self.api_auth() || self.quota.is_some() || self.rate_limit.is_some_and(|r| !r.key.is_ip())
    }
}

/// Country filter of a route. The client address is the one the IP allow
/// list sees (the connection's peer, or the address a trusted proxy
/// forwarded). `deny` wins; with a non-empty `allow` only those countries
/// pass. Private, loopback and unlisted addresses have no country and
/// follow `unknown`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Countries {
    /// ISO 3166-1 alpha-2 codes, upper case (`"IT"`, `"TR"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    /// What to do with an address whose country is not known. Default:
    /// `deny` when `allow` is set, `allow` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<UnknownCountry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UnknownCountry {
    Allow,
    Deny,
}

impl Countries {
    /// Whether an address without a country passes.
    pub fn unknown_allowed(&self) -> bool {
        match self.unknown {
            Some(u) => u == UnknownCountry::Allow,
            None => self.allow.is_empty(),
        }
    }
}

/// Network filter of a route: like [`Countries`], by the number of the
/// autonomous system (the operator: a provider, a hosting company) an
/// address belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AsnRule {
    /// AS numbers (`64496`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<u32>,
    /// What to do with an address no operator is known for. Default:
    /// `deny` when `allow` is set, `allow` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<UnknownCountry>,
}

impl AsnRule {
    /// Whether an address of an unknown network passes.
    pub fn unknown_allowed(&self) -> bool {
        match self.unknown {
            Some(u) => u == UnknownCountry::Allow,
            None => self.allow.is_empty(),
        }
    }
}

impl GatewayConfig {
    /// Whether a rule that runs names AS numbers (`geoip.asn_database` is
    /// read only then).
    pub fn uses_asns(&self) -> bool {
        self.blocklist.as_ref().is_some_and(|b| !b.asns.is_empty())
            || self
                .routes
                .iter()
                .any(|r| r.middlewares.runs(MiddlewareKind::Asn))
    }

    /// Whether an AS number is written anywhere, also in a rule that is
    /// switched off.
    pub fn names_asns(&self) -> bool {
        self.uses_asns() || self.routes.iter().any(|r| r.middlewares.asn.is_some())
    }
}

/// Custom error pages of a route (Traefik's `errors` middleware, without
/// a separate error service). A page is looked up by the exact code
/// (`"404"`), then by its class (`"4xx"`, `"5xx"`), then the built-in page
/// is used. Pages are HTML; `{{status}}`, `{{reason}}`, `{{request_id}}`
/// and `{{host}}` are replaced with HTML-escaped values. Clients that ask
/// for JSON or plain text get the built-in JSON or text answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ErrorPages {
    /// Upstream status codes replaced when `intercept_upstream` is on:
    /// single codes (`"404"`) or ranges (`"500-599"`), all within 400-599.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<String>,
    /// Pages by key: an exact code (`"503"`) or a class (`"4xx"`, `"5xx"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pages: BTreeMap<String, String>,
    /// A directory of `<key>.html` files (`404.html`, `5xx.html`), read
    /// when the configuration is applied, not per request. Links and
    /// anything but regular files are refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<PathBuf>,
    /// Replace the upstream's own responses whose status is in `status`
    /// (the upstream's body and headers are dropped). Never for `HEAD`
    /// bodies, `101`, `304` or a response already being sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub intercept_upstream: bool,
}

/// A key of [`ErrorPages::pages`] (`"404"`, `"5xx"`) as the code range it
/// covers, or `None` for anything else.
pub fn error_page_key(key: &str) -> Option<std::ops::RangeInclusive<u16>> {
    match key {
        "4xx" => Some(400..=499),
        "5xx" => Some(500..=599),
        k if k.len() == 3 && k.bytes().all(|b| b.is_ascii_digit()) => {
            let c: u16 = k.parse().ok()?;
            (400..=599).contains(&c).then_some(c..=c)
        }
        _ => None,
    }
}

/// An entry of [`ErrorPages::status`] (`"404"`, `"500-599"`) as a range of
/// codes within 400-599, or `None`.
pub fn error_status_range(entry: &str) -> Option<std::ops::RangeInclusive<u16>> {
    let code = |s: &str| -> Option<u16> {
        if s.len() != 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let c: u16 = s.parse().ok()?;
        (400..=599).contains(&c).then_some(c)
    };
    match entry.split_once('-') {
        None => code(entry).map(|c| c..=c),
        Some((a, b)) => {
            let (a, b) = (code(a)?, code(b)?);
            (a <= b).then_some(a..=b)
        }
    }
}

/// Brute-force protection for login endpoints. Every `POST` to a counted
/// path is an attempt, and so is a basic-auth request with wrong
/// credentials; right basic-auth credentials clear the client's count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LoginGuard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<LoginPreset>,
    /// Login paths (`/login`), compared after percent-decoding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default = "default_login_failures")]
    pub max_failures: u32,
    #[serde(default = "default_login_window")]
    pub window_seconds: u32,
    #[serde(default = "default_login_ban")]
    pub ban_seconds: u32,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self {
            preset: None,
            paths: Vec::new(),
            max_failures: default_login_failures(),
            window_seconds: default_login_window(),
            ban_seconds: default_login_ban(),
        }
    }
}

fn default_login_failures() -> u32 {
    10
}
fn default_login_window() -> u32 {
    300
}
fn default_login_ban() -> u32 {
    900
}

/// Login paths of known applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LoginPreset {
    /// Counts `/wp-login.php`; a refused client is also kept from
    /// `/xmlrpc.php` (whose calls carry passwords).
    Wordpress,
}

impl LoginPreset {
    /// Paths whose `POST` answers tell a failed login from a good one.
    pub fn paths(self) -> &'static [&'static str] {
        match self {
            Self::Wordpress => &["/wp-login.php"],
        }
    }

    /// Paths closed to a refused client but not counted: their answers do
    /// not tell a failed login apart (XML-RPC answers 200 either way, so
    /// counting it would refuse busy legitimate clients).
    pub fn closed_paths(self) -> &'static [&'static str] {
        match self {
            Self::Wordpress => &["/xmlrpc.php"],
        }
    }
}

impl Middlewares {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The headers this route's authentication sets on requests for the
    /// application (the consumer, an e-mail address, a client certificate,
    /// what a sign-in service answers) or reads a key from.
    pub fn identity_headers(&self) -> Vec<&str> {
        let mut out: Vec<&String> = Vec::new();
        if let Some(k) = &self.api_key {
            out.extend(k.consumer_header.iter().chain(&k.header));
        }
        for j in [&self.jwt, &self.introspection].into_iter().flatten() {
            out.extend(&j.consumer_header);
        }
        if let Some(o) = &self.oidc {
            out.extend(o.consumer_header.iter().chain(&o.email_header));
            out.extend(&o.groups_header);
        }
        if let Some(l) = &self.ldap {
            out.extend(l.user_header.iter().chain(&l.email_header));
            out.extend(&l.groups_header);
        }
        if let Some(c) = &self.client_certificate {
            out.extend(c.name_header.iter().chain(&c.fingerprint_header));
        }
        if let Some(f) = &self.forward_auth {
            out.extend(&f.response_headers);
        }
        out.into_iter().map(String::as_str).collect()
    }
}

/// Token bucket per client address: `average` requests per
/// `period_seconds`, bursts up to `burst`. Excess requests get 429.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub average: u32,
    pub burst: u32,
    #[serde(default = "default_rate_period")]
    pub period_seconds: u32,
    /// Who shares one bucket: the client address (default), or, on a
    /// route with API authentication, the consumer, the API key or the
    /// token's subject (checked after authentication).
    #[serde(default, skip_serializing_if = "RateLimitKey::is_ip")]
    pub key: RateLimitKey,
}

/// What a [`RateLimit`] counts by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKey {
    /// The client address (IPv6 by its /64).
    #[default]
    Ip,
    /// The authenticated consumer (a token's subject when it maps to no
    /// consumer).
    Consumer,
    /// The API key's id (`api_key` routes only).
    ApiKey,
    /// The token's subject (`jwt`, `introspection`, `oidc` and `ldap`
    /// routes).
    Subject,
}

impl RateLimitKey {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn is_ip(&self) -> bool {
        *self == Self::Ip
    }
}

fn default_rate_period() -> u32 {
    1
}

/// Sends every request to another origin, keeping the query, and the path
/// unless `path` changes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OriginRedirect {
    /// `https://host[:port]` or `http://host[:port]`, no path. `{host}` as
    /// the host is the one the request asks for (`https://{host}:8443`).
    pub to: String,
    /// 301 when true, 302 otherwise (when `status` is not set).
    #[serde(default)]
    pub permanent: bool,
    /// The status code: 301, 302, 307 or 308. 307 and 308 keep the method
    /// and body. Overrides `permanent`, which must not contradict it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Changes the path, as the `rewrite` of a `forward` action does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathRewrite>,
}

/// Stands for the requested host in [`OriginRedirect::to`].
pub const REQUESTED_HOST: &str = "{host}";

impl OriginRedirect {
    /// The status code this redirect answers with.
    #[must_use]
    pub fn code(&self) -> u16 {
        match (self.status, self.permanent) {
            (Some(s), _) => s,
            (None, true) => 301,
            (None, false) => 302,
        }
    }
}

/// A basic-auth user with a bcrypt hash (`$2a$`, `$2b$` or `$2y$`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BasicAuthUser {
    pub username: String,
    pub hash: String,
}

impl fmt::Debug for BasicAuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuthUser")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Parses `ip` or `ip/prefix` into a network address and prefix length.
pub fn parse_cidr(s: &str) -> Result<(std::net::IpAddr, u8), String> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: std::net::IpAddr = addr
        .parse()
        .map_err(|_| format!("'{s}' is not an IP address or CIDR range"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        None => max,
        Some(b) => b
            .parse::<u8>()
            .ok()
            .filter(|n| *n <= max && n.to_string() == b)
            .ok_or_else(|| format!("'{s}' has an invalid prefix length"))?,
    };
    // An IPv4-mapped entry (`::ffff:a.b.c.d/n`) is the IPv4 range it
    // names: clients are compared in their canonical form. A prefix that
    // reaches outside the mapped block is refused.
    if let std::net::IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        let v4_bits = bits
            .checked_sub(96)
            .ok_or_else(|| format!("'{s}': an IPv4-mapped range needs a prefix of at least 96"))?;
        return Ok((std::net::IpAddr::V4(v4), v4_bits));
    }
    Ok((ip, bits))
}

/// Headers a middleware may not set or remove: they carry the framing,
/// routing or connection management.
pub const RESERVED_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
    "x-forwarded-prefix",
];

/// Whether a middleware may set, add or remove the header `name` (lower
/// case). `X-Forwarded-Prefix` is written by the gateway for a rewritten
/// path; a route may say another one to the application.
pub fn may_set_header(name: &str, of_request: bool) -> bool {
    !RESERVED_HEADERS.contains(&name) || (of_request && name == "x-forwarded-prefix")
}

/// The header a name in `request_headers` or `response_headers` is about:
/// without the `+` of an added value.
pub fn ruled_header(name: &str) -> &str {
    name.strip_prefix('+').unwrap_or(name)
}

/// A request header condition: the name (case-insensitive) must carry
/// exactly `value` (case-sensitive), or a value in which `regex` is found.
/// Exactly one of the two is given. A header sent more than once matches
/// with any of its values, unless they are `joined`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HeaderMatch {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// A regular expression ([`path_regex`]), for example
    /// `(?i)googlebot|bingbot`. Without `^` and `$` it may match anywhere
    /// in the value. Values over [`path_regex::MAX_VALUE`] bytes never
    /// match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    /// A header sent more than once has one value: all of its lines, with
    /// `, ` between them. So NGINX reads it, and an import from there: a
    /// line that a proxy adds to those of the visitor then counts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub joined: bool,
}

/// A query parameter condition. Name and value are written as the
/// application reads them (`a b`, not `a%20b`), and case counts in both.
/// A parameter sent more than once matches with any of its values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QueryMatch {
    pub name: String,
    /// Empty: the parameter without a value (`?debug` or `?debug=`).
    #[serde(default)]
    pub value: String,
}

fn default_path_prefix() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteAction {
    /// Proxy to an upstream of the same tenant.
    Forward {
        upstream: String,
        /// Changes the path sent upstream; the query is kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rewrite: Option<PathRewrite>,
    },
    /// Redirect to the same host and path over HTTPS.
    RedirectHttps {
        #[serde(default = "default_redirect_status")]
        status: u16,
    },
    /// Redirect to one fixed absolute URL (another site, a file on a code
    /// host). The target is this document's: nothing of the request goes
    /// into it but, with `keep_query`, its query string.
    Redirect {
        /// `https://` or `http://`, a lower-case host or IP address, an
        /// optional port, path, query and fragment; printable ASCII
        /// without spaces or backslashes, at most
        /// [`bounds::MAX_REDIRECT_URL_LEN`] bytes.
        #[cfg_attr(feature = "schema", schemars(length(max = 2048)))]
        to: String,
        /// 301, 302 (the default), 307 or 308. 307 and 308 keep the
        /// method and body.
        #[serde(default = "default_url_redirect_status")]
        status: u16,
        /// Appends the request's query string to `to` (after `&` when
        /// `to` has a query). Not with a fragment in `to`.
        #[serde(default, skip_serializing_if = "is_false")]
        keep_query: bool,
    },
    /// Answer with this status and its reason phrase (for example 500 for a
    /// Kubernetes route whose backends do not resolve). Not a redirect
    /// status (301, 302, 303, 307, 308): those need the `redirect` action.
    Respond {
        status: u16,
        /// Plain text sent instead of the reason phrase (at most
        /// [`bounds::MAX_RESPOND_BODY_BYTES`]). An error status with a
        /// body is sent as it is: no error page replaces it. Not with 204,
        /// 205 or 304, whose responses have no body.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(length(max = 1024)))]
        body: Option<String>,
    },
    /// Files under `root`, addressed by the full request path (`root`
    /// semantics, like Nginx). Nothing outside `root` is reachable: paths
    /// are resolved beneath an open directory handle, so neither `..` nor
    /// a symbolic link can leave it. Hidden files (a segment starting with
    /// `.`) are never served, `/.well-known/` excepted.
    Static(StaticSite),
    /// A PHP site: existing `.php` files run in PHP-FPM over FastCGI
    /// (PHP never runs in the gateway); other files are served like a
    /// static site; anything else goes to the front controller.
    Php(PhpSite),
    /// The AI Gateway: an OpenAI-compatible API (`/v1/chat/completions`,
    /// `/v1/embeddings`, `/v1/models` below the route's path) over the
    /// `ai_gateway` section's providers. Needs API authentication on the
    /// route.
    Ai(AiRoute),
}

impl RouteAction {
    /// The action's `type`.
    pub fn kind(&self) -> &'static str {
        match self {
            RouteAction::Forward { .. } => "forward",
            RouteAction::RedirectHttps { .. } => "redirect_https",
            RouteAction::Redirect { .. } => "redirect",
            RouteAction::Respond { .. } => "respond",
            RouteAction::Static(_) => "static",
            RouteAction::Php(_) => "php",
            RouteAction::Ai(_) => "ai",
        }
    }
}

/// A PHP site (see [`RouteAction::Php`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PhpSite {
    /// Document root as the gateway sees it (existence checks and static
    /// files), with the same confinement as a static site.
    pub root: PathBuf,
    /// PHP-FPM: `unix:/run/php/fpm.sock` or `host:port`.
    pub fpm: String,
    /// Document root as PHP-FPM sees it (`SCRIPT_FILENAME`), when it
    /// differs (another container). Defaults to `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fpm_root: Option<PathBuf>,
    /// Files tried, in order, for a directory.
    #[serde(default = "default_php_index")]
    pub index: Vec<String>,
    /// Script that handles paths with no file (WordPress, Laravel:
    /// `/index.php`). Without it a miss is 404.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub front_controller: Option<String>,
    /// Path prefixes where `.php` files are never run (uploads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_php_under: Vec<String>,
    /// `Cache-Control` for static files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
    /// Longest wait for PHP's response headers.
    #[serde(default = "default_php_timeout_ms")]
    pub timeout_ms: u64,
    /// Most connections to PHP-FPM at once; at most the pool's
    /// `pm.max_children`. When set, connections are kept open and reused
    /// (FastCGI keep-conn), and requests beyond it wait for a free one.
    /// Unset: a new connection per request and no limit here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
}

fn default_php_index() -> Vec<String> {
    vec!["index.php".into(), "index.html".into()]
}

fn default_php_timeout_ms() -> u64 {
    60_000
}

/// A static site (see [`RouteAction::Static`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StaticSite {
    /// Absolute directory as the gateway sees it.
    pub root: PathBuf,
    /// Files tried, in order, for a directory.
    #[serde(default = "default_index_files")]
    pub index: Vec<String>,
    /// Served (200) when nothing matches, for single-page apps, e.g.
    /// `/index.html`. Without it a miss is 404.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// `Cache-Control` sent with every file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
}

fn default_index_files() -> Vec<String> {
    vec!["index.html".into()]
}

/// How the upstream path is derived from the request path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PathRewrite {
    /// Every request goes to this fixed path (for example a maintenance or
    /// suspension page).
    Replace { path: String },
    /// The route's `path_prefix` is replaced by `with`: with prefix `/api`,
    /// `with: "/"` sends `/api/x` as `/x` (strip prefix) and `with: "/v1"`
    /// sends it as `/v1/x`. The removed prefix goes upstream in
    /// `X-Forwarded-Prefix`.
    ReplacePrefix { with: String },
    /// What a regular expression finds in the path is replaced by `with`
    /// ([`path_replace`]), in which `$1`, `${1}` and `${name}` are the
    /// expression's parts: `^/api/v[0-9]+/(.*)$` with `/$1` sends
    /// `/api/v2/users` as `/users`. A path without a match goes on as it is.
    ReplaceRegex { regex: String, with: String },
}

impl PathRewrite {
    /// The field that is wrong, and why. A target may end with '/' (`/v2/`
    /// keeps the slash before the rest of the path); otherwise it obeys the
    /// path prefix rules.
    fn check(&self) -> Result<(), (&'static str, String)> {
        let (field, value) = match self {
            Self::Replace { path } => ("path", path),
            Self::ReplacePrefix { with } => ("with", with),
            // [`Validator::rewrite`].
            Self::ReplaceRegex { .. } => return Ok(()),
        };
        let value = match value.strip_suffix('/') {
            Some(t) if !t.is_empty() => t,
            _ => value,
        };
        check_path_prefix(value).map_err(|why| (field, why))
    }
}

fn default_redirect_status() -> u16 {
    308
}

/// Temporary by default: browsers keep a 301 or 308 long after the
/// document changes.
fn default_url_redirect_status() -> u16 {
    302
}

/// The statuses whose answer tells the client to go to `Location`.
#[must_use]
pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// A `redirect` action's target (see [`RouteAction::Redirect`]): an
/// absolute `https://` or `http://` URL whose origin passes
/// [`check_origin`], then printable ASCII without spaces or backslashes
/// (a browser reads `\` as `/`, which would change the host it goes to).
pub fn check_redirect_url(to: &str) -> Result<(), String> {
    if to.len() > bounds::MAX_REDIRECT_URL_LEN {
        return Err(format!(
            "must be at most {} bytes",
            bounds::MAX_REDIRECT_URL_LEN
        ));
    }
    if let Some(b) = to.bytes().find(|b| !(0x21..=0x7e).contains(b)) {
        return Err(if b.is_ascii_control() || b == b' ' {
            "must not contain spaces or control characters".into()
        } else {
            "must be ASCII; percent-encode other characters".into()
        });
    }
    if to.contains('\\') {
        return Err("must not contain backslashes".into());
    }
    let after_scheme = to
        .strip_prefix("https://")
        .or_else(|| to.strip_prefix("http://"))
        .ok_or("must be an absolute URL starting with https:// or http://")?;
    let authority_len = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_len].contains('@') {
        return Err("must not carry a user name or password".into());
    }
    let origin = &to[..to.len() - after_scheme.len() + authority_len];
    check_origin(origin).map_err(|why| format!("{why} (in the URL's origin '{origin}')"))
}

/// Resource limits of the data plane. Connection limits apply to running
/// listeners when a configuration is applied (a lowered one admits nobody
/// new until enough connections closed); the others apply to new
/// connections and requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_max_connections")]
    pub max_connections_per_listener: u32,
    /// Open connections across all listeners (HTTP, HTTPS, TCP and
    /// HTTP/3); unset or 0: no total beyond the per-listener limits. At
    /// the limit TCP listeners stop accepting (the kernel backlog holds
    /// new connections) and HTTP/3 refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    /// Requests one tenant may have in flight at once across all its
    /// routes (fair share between tenants); unset or 0: no limit. Over
    /// it: 503 with `Retry-After`, no queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight_per_tenant: Option<u32>,
    /// Protection profile for the overload limits left unset here and on
    /// routes and upstreams (`off`, `standard`, `adaptive`).
    #[serde(default, skip_serializing_if = "is_off")]
    pub protection: Protection,
    /// Per-tenant exceptions to `max_in_flight_per_tenant` (0: that tenant
    /// has no limit).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tenant_in_flight: BTreeMap<String, u32>,
    /// Refuse new requests while memory is nearly exhausted (cgroup v2
    /// `memory.current` against `memory.max`, else the resident set
    /// against the host's memory). Absent: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_shedding: Option<MemoryShedding>,
    #[serde(default = "default_max_body")]
    pub max_request_body_bytes: u64,
    /// Time for a whole request head: from the connection's start for its
    /// first request, from the first byte of the head for later ones. The
    /// wait between two requests is `idle_connection_timeout_ms`.
    #[serde(default = "default_header_read_ms")]
    pub request_header_timeout_ms: u64,
    #[serde(default = "default_tls_handshake_ms")]
    pub tls_handshake_timeout_ms: u64,
    #[serde(default = "default_max_headers")]
    pub max_request_headers: u32,
    /// Largest HTTP/1 request head (request line and headers) in bytes,
    /// over it 431; also the HTTP/2 header list limit. Unset: HTTP/1 uses
    /// hyper's read buffer limit (417,792 bytes), HTTP/2 64 KiB. The URI
    /// is part of the head, so this bounds it too (hyper answers 414 only
    /// past its fixed 65,534 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_head_bytes: Option<u32>,
    /// Open connections one client (an IPv4 address or an IPv6 /64) may
    /// hold across the gateway's listeners (HTTP/3 included); 0 turns the
    /// limit off. Trusted proxies are not counted, the clients they name
    /// in a PROXY header are.
    #[serde(default = "default_max_connections_per_client")]
    pub max_connections_per_client: u32,
    /// Requests one client may have in flight at once (HTTP/2 streams
    /// included); 0 turns the limit off. Over the limit: 429. Unset: off,
    /// or 256 under a protection profile (see
    /// [`Limits::effective_max_requests_per_client`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_client: Option<u32>,
    /// Longest wait for the next piece of a request body.
    #[serde(default = "default_body_idle_ms")]
    pub request_body_idle_timeout_ms: u64,
    /// Slowest average request body rate tolerated after the first 10
    /// seconds, in bytes per second; 0 turns the check off.
    #[serde(default = "default_body_rate")]
    pub min_request_body_rate: u64,
    /// Longest a request body may take in all.
    #[serde(default = "default_body_total_ms")]
    pub request_body_timeout_ms: u64,
    /// How long an HTTP/1.1 keep-alive or HTTP/2 connection may stay open
    /// with no request in flight before it is closed (HTTP/2 with a
    /// GOAWAY), freeing its listener slot; 0 turns it off. Requests in
    /// flight, including long responses and upgraded tunnels, are never
    /// cut by it.
    #[serde(default = "default_idle_connection_ms")]
    pub idle_connection_timeout_ms: u64,
    /// Longest a piece of a response may wait for the client to take it
    /// (a client that stops reading, or keeps its HTTP/2 window shut);
    /// then the connection is dropped, and the upstream connections its
    /// responses were reading are released. 0 turns it off.
    #[serde(default = "default_client_write_ms")]
    pub client_write_timeout_ms: u64,
    /// Slowest rate, in bytes per second, at which a client may take
    /// responses while the gateway has data waiting for it, measured over
    /// each 10 seconds of such waiting; a client under it is dropped like
    /// a slow reader. 0 (the default) turns the check off.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub min_response_rate: u64,
    /// How long an upgraded tunnel (WebSocket) may pass no byte in either
    /// direction before it is closed; 0 turns it off.
    #[serde(default = "default_tunnel_idle_ms")]
    pub tunnel_idle_timeout_ms: u64,
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// Memory-aware load shedding. The gateway samples its memory use every
/// `interval_ms`; at `high_percent` of the limit it starts refusing new
/// requests with 503 (ACME challenges and the admin API are never refused;
/// health checks are the gateway's own outbound requests) and stops
/// admitting responses to the cache, and it resumes only once use is back
/// at `low_percent` (hysteresis, so it does not flap).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MemoryShedding {
    /// `false` keeps the settings but turns shedding off.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_memory_high")]
    pub high_percent: u8,
    #[serde(default = "default_memory_low")]
    pub low_percent: u8,
    #[serde(default = "default_memory_interval_ms")]
    pub interval_ms: u64,
    /// The limit to measure against instead of the cgroup's or the
    /// host's (bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
}

impl Default for MemoryShedding {
    fn default() -> Self {
        Self {
            enabled: true,
            high_percent: default_memory_high(),
            low_percent: default_memory_low(),
            interval_ms: default_memory_interval_ms(),
            limit_bytes: None,
        }
    }
}

/// 90 %: room for the requests already admitted to finish before the
/// kernel's OOM killer acts; 80 % to resume leaves a margin that one burst
/// does not cross again at once.
/// Bounds of `limits.max_request_head_bytes`: hyper refuses a read buffer
/// below 8 KiB; 1 MiB is over twice its default.
pub const MIN_REQUEST_HEAD_BYTES: u32 = 8_192;
pub const MAX_REQUEST_HEAD_BYTES: u32 = 1_048_576;

fn default_memory_high() -> u8 {
    90
}
fn default_memory_low() -> u8 {
    80
}
fn default_memory_interval_ms() -> u64 {
    1_000
}

impl Limits {
    /// Memory shedding as applied: `None` when off.
    pub fn effective_memory_shedding(&self) -> Option<MemoryShedding> {
        match &self.memory_shedding {
            Some(m) => Some(m.clone()).filter(|m| m.enabled),
            None => self
                .protection
                .memory_shedding()
                .then(MemoryShedding::default),
        }
    }

    /// `max_requests_per_client` as applied: 0 is no limit. Under a
    /// protection profile an unset value is 256: the gates a profile turns
    /// on (route 2,048, tenant 4,096 in flight) are shared, and without a
    /// per-client bound one address multiplexing HTTP/2 streams could fill
    /// them for everyone. 256 leaves room for an office or carrier NAT
    /// address: browsers open at most 6 HTTP/1.1 connections or one HTTP/2
    /// connection per site with up to 100 streams, and few hold more than
    /// a handful of requests open at once.
    pub fn effective_max_requests_per_client(&self) -> u32 {
        self.max_requests_per_client
            .unwrap_or_else(|| self.protection.requests_per_client())
    }

    /// `max_connections` as applied: 0 is no total limit.
    pub fn effective_max_connections(&self) -> u32 {
        self.max_connections
            .unwrap_or_else(|| self.protection.total_connections())
    }

    /// The in-flight limit of `tenant`'s requests; 0 is no limit.
    pub fn tenant_max_in_flight(&self, tenant: &str) -> u32 {
        self.tenant_in_flight
            .get(tenant)
            .copied()
            .unwrap_or_else(|| {
                self.max_in_flight_per_tenant
                    .unwrap_or_else(|| self.protection.tenant_in_flight())
            })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections_per_listener: default_max_connections(),
            max_connections: None,
            max_in_flight_per_tenant: None,
            protection: Protection::Off,
            tenant_in_flight: BTreeMap::new(),
            memory_shedding: None,
            max_request_body_bytes: default_max_body(),
            request_header_timeout_ms: default_header_read_ms(),
            tls_handshake_timeout_ms: default_tls_handshake_ms(),
            max_request_headers: default_max_headers(),
            max_request_head_bytes: None,
            max_connections_per_client: default_max_connections_per_client(),
            max_requests_per_client: None,
            request_body_idle_timeout_ms: default_body_idle_ms(),
            min_request_body_rate: default_body_rate(),
            request_body_timeout_ms: default_body_total_ms(),
            idle_connection_timeout_ms: default_idle_connection_ms(),
            client_write_timeout_ms: default_client_write_ms(),
            min_response_rate: 0,
            tunnel_idle_timeout_ms: default_tunnel_idle_ms(),
        }
    }
}

fn default_max_connections() -> u32 {
    10_000
}
/// Highest `max_request_body_bytes`: 1 TiB.
pub const MAX_BODY_LIMIT: u64 = 1 << 40;
fn default_max_body() -> u64 {
    100 * 1024 * 1024
}
fn default_header_read_ms() -> u64 {
    10_000
}
fn default_tls_handshake_ms() -> u64 {
    10_000
}
fn default_max_headers() -> u32 {
    100
}
/// 256: 2.5 % of a listener's default 10,000 slots, so one address cannot
/// fill one (40 addresses can, and that is a volumetric attack, not one
/// client); room for about 40 browsers on HTTP/1.1 (6 connections each)
/// or 256 on HTTP/2 behind one office NAT or carrier-grade NAT address.
fn default_max_connections_per_client() -> u32 {
    256
}
fn default_body_idle_ms() -> u64 {
    30_000
}
fn default_body_rate() -> u64 {
    1_024
}
fn default_body_total_ms() -> u64 {
    600_000
}
/// 75 s: nginx's keep-alive timeout, and above the 60 s idle timeout of
/// common cloud load balancers, so a balancer in front closes first and
/// never sends a request on a connection the gateway is closing.
fn default_idle_connection_ms() -> u64 {
    75_000
}
/// 60 s, nginx's `send_timeout`: long enough for a phone on a bad link,
/// short enough that a reader that stopped does not hold an upstream
/// connection for minutes.
fn default_client_write_ms() -> u64 {
    60_000
}
/// Five minutes: far above the heartbeat of common WebSocket libraries
/// (Socket.IO 25 s, SignalR 15 s, Phoenix 30 s) and of nginx's 60 s
/// `proxy_read_timeout`, which already cuts tunnels that stay quiet longer,
/// so working applications are not affected; an abandoned tunnel stops
/// holding its connection and concurrency places after it.
fn default_tunnel_idle_ms() -> u64 {
    300_000
}

/// One problem found in a document. `path` points at the offending field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConfigError {
    pub path: String,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// All problems of a rejected document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationErrors(pub Vec<ConfigError>);

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0.len();
        write!(
            f,
            "{n} configuration error{}",
            if n == 1 { "" } else { "s" }
        )?;
        for e in self.0.iter().take(20) {
            write!(f, "; {e}")?;
        }
        if n > 20 {
            write!(f, "; and {} more", n - 20)?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationErrors {}

/// Errors from [`GatewayConfig::from_json`].
#[derive(Debug)]
pub enum ParseError {
    /// What does not fit the schema and where, never the value itself.
    Json(String),
    Invalid(ValidationErrors),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "configuration is not valid JSON for the schema: {e}"),
            Self::Invalid(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ParseError {}

impl GatewayConfig {
    /// The upstreams by id, for whoever looks up more than one: going
    /// through the list for each takes minutes for the largest documents.
    #[must_use]
    pub fn upstreams_by_id(&self) -> HashMap<&str, &Upstream> {
        let all = self.upstreams.iter();
        all.map(|u| (u.id.as_str(), u)).collect()
    }

    /// An empty document of the current schema version.
    pub fn empty() -> Self {
        Self {
            version: SCHEMA_VERSION,
            revision: None,
            listeners: Vec::new(),
            certificates: Vec::new(),
            certificate_watch_interval_ms: default_cert_watch_ms(),
            upstreams: Vec::new(),
            routes: Vec::new(),
            tcp_routes: Vec::new(),
            udp_routes: Vec::new(),
            limits: Limits::default(),
            resolver: Resolver::default(),
            acme: None,
            cache: None,
            cluster: None,
            geoip: None,
            blocklist: None,
            error_pages: ErrorPageSettings::default(),
            modules: Modules::default(),
            api_gateway: None,
            ai_gateway: None,
            waf: None,
            security_headers: None,
            exclusive_hosts: false,
        }
    }

    /// Distinct target names (host, port) the document refers to.
    pub fn target_names(&self) -> BTreeSet<(&str, u16)> {
        self.upstreams
            .iter()
            .flat_map(|u| &u.targets)
            .map(|t| &t.address)
            // The WAF's address, when it is a name, is resolved the same way.
            .chain(self.waf.as_ref().map(|w| &w.address))
            .filter_map(TargetAddress::dns_name)
            .collect()
    }

    fn read(bytes: &[u8]) -> Result<Self, ParseError> {
        serde_json::from_slice(bytes).map_err(|e| ParseError::Json(unreadable(&e, bytes)))
    }

    /// Parses and validates a JSON document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ParseError> {
        let mut cfg = Self::read(bytes)?;
        cfg.normalize();
        cfg.validate().map_err(ParseError::Invalid)?;
        Ok(cfg)
    }

    /// Parses a document this installation stored earlier (the gateway's
    /// last known good document, the panel's running version), which an
    /// earlier build with more modules may have written. The parts that
    /// need a module this build lacks, and listener `trusted_proxies` that
    /// trust nearly every peer, are left out ([`Self::leave_out_unbuilt`])
    /// and returned; the rest is validated as usual. Never for a new write: that goes through
    /// [`Self::from_json`] and is refused.
    pub fn from_stored_json(bytes: &[u8]) -> Result<(Self, Vec<modules::ModuleUse>), ParseError> {
        let mut cfg = Self::read(bytes)?;
        let left_out = cfg.leave_out_unbuilt();
        cfg.normalize();
        cfg.validate_stored().map_err(ParseError::Invalid)?;
        Ok((cfg, left_out))
    }

    /// Lower-cases host names, strips a trailing dot and writes an IPv6
    /// address the usual way, so equal names compare equal. [`Self::from_json`] calls this before validating.
    pub fn normalize(&mut self) {
        for r in &mut self.routes {
            for h in &mut r.headers {
                h.name = h.name.trim().to_ascii_lowercase();
            }
            r.headers.sort();
            r.query.sort();
            for m in &mut r.methods {
                *m = m.trim().to_ascii_uppercase();
            }
            r.methods.sort();
            r.methods.dedup();
        }
        let hosts = self
            .routes
            .iter_mut()
            .flat_map(|r| r.hosts.iter_mut())
            .chain(
                self.certificates
                    .iter_mut()
                    .flat_map(|c| c.hosts.iter_mut()),
            )
            .chain(
                self.acme
                    .iter_mut()
                    .flat_map(|a| a.certificates.iter_mut())
                    .flat_map(|c| c.hosts.iter_mut()),
            );
        let target_names = self.upstreams.iter_mut().flat_map(|u| {
            let sni = u.tls.as_mut().and_then(|t| t.server_name.as_mut());
            let check = u.health_check.as_mut().and_then(|h| h.host.as_mut());
            u.targets
                .iter_mut()
                .filter_map(|t| match &mut t.address {
                    TargetAddress::Name { host, .. }
                    | TargetAddress::Https(HttpsAddress {
                        host: HttpsHost::Name(host),
                        ..
                    }) => Some(host),
                    TargetAddress::Ip(_) | TargetAddress::Unix(_) | TargetAddress::Https(_) => None,
                })
                .chain(sni)
                .chain(check)
        });
        for host in hosts.chain(target_names) {
            *host = normal_name(host);
        }
    }

    /// Checks one forward route's middlewares as [`GatewayConfig::validate`]
    /// would, for a control plane that stores them before it renders a
    /// document (Ployrix's domain rules). Paths in the errors start at
    /// `middlewares`.
    pub fn validate_middlewares(m: &Middlewares) -> Result<(), ValidationErrors> {
        let mut v = Validator::default();
        v.middlewares("route", m);
        if let Some(policy) = &m.cache {
            v.cache_policy("route.middlewares.cache", policy);
        }
        for e in &mut v.errors {
            if let Some(rest) = e.path.strip_prefix("route.") {
                e.path = rest.to_owned();
            }
        }
        if v.errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(v.errors))
        }
    }

    /// Gives back the room its lists were read into and do not use: the
    /// document stays in memory for as long as it runs, and a list of one
    /// host is read into room for four.
    pub fn compact(&mut self) {
        for r in &mut self.routes {
            r.listeners.shrink_to_fit();
            r.hosts.shrink_to_fit();
        }
        for u in &mut self.upstreams {
            u.targets.shrink_to_fit();
        }
        self.routes.shrink_to_fit();
        self.upstreams.shrink_to_fit();
    }

    /// The document as the gateway runs it: borrowed unchanged unless a
    /// route switches middlewares off, otherwise with those cleared.
    pub fn without_disabled(&self) -> std::borrow::Cow<'_, GatewayConfig> {
        if self
            .routes
            .iter()
            .all(|r| r.middlewares.disabled.is_empty())
        {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut doc = self.clone();
        for r in &mut doc.routes {
            if !r.middlewares.disabled.is_empty() {
                r.middlewares = r.middlewares.effective();
            }
        }
        std::borrow::Cow::Owned(doc)
    }

    /// Settings that are valid but probably not what the operator wants:
    /// logged when the document is applied, never a reason to refuse it.
    /// Today: a route with token `introspection` and no rate limit by
    /// address (every unknown token, which anyone can make up, costs a call
    /// to the authorization server).
    pub fn warnings(&self) -> Vec<ConfigError> {
        let mut out: Vec<ConfigError> = self
            .routes
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.middlewares.introspection.is_some()
                    && !r.middlewares.rate_limit.is_some_and(|rl| rl.key.is_ip())
            })
            .map(|(i, _)| ConfigError {
                path: format!("routes[{i}].middlewares.rate_limit"),
                message: "an introspection route without a rate limit by address: every made-up token costs a call to the authorization server; add rate_limit (key ip)".into(),
            })
            .collect();
        // The gateway counts requests that match no route under the route
        // label `none` (metrics, live traffic): a route of that name
        // shares the series.
        out.extend(
            self.routes
                .iter()
                .enumerate()
                .filter(|(_, r)| r.id == UNMATCHED_ROUTE_LABEL)
                .map(|(i, _)| ConfigError {
                    path: format!("routes[{i}].id"),
                    message: "requests that match no route are counted as route `none` in metrics and live traffic, so this route's numbers are mixed with theirs; give it another id".into(),
                }),
        );
        // Refused for new writes; one stored by an earlier build still
        // answers, with no `Location` to follow.
        out.extend(
            self.routes
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    matches!(r.action, RouteAction::Respond { status, .. } if is_redirect_status(status))
                })
                .map(|(i, _)| ConfigError {
                    path: format!("routes[{i}].action.status"),
                    message: "a respond route answers this redirect status without a Location, so clients go nowhere; use the \"redirect\" action".into(),
                }),
        );
        out.extend(forward_auth::warnings(self));
        out.extend(ldap::warnings(self));
        out.extend(cors::warnings(self));
        out.extend(sticky::warnings(self));
        // Every client looks like the balancer there, so the list would
        // never match one.
        for (i, r) in self.routes.iter().enumerate() {
            if r.middlewares.runs(MiddlewareKind::IpDenylist)
                && let Some(l) = self
                    .listeners
                    .iter()
                    .find(|l| l.client_address_unknown && r.listeners.contains(&l.name))
            {
                out.push(ConfigError {
                    path: format!("routes[{i}].middlewares.ip_denylist"),
                    message: format!(
                        "listener {} does not see its clients' addresses, so this list refuses nobody there",
                        l.name
                    ),
                });
            }
        }
        for (i, r) in self.routes.iter().enumerate() {
            out.extend(order_warnings(
                &r.middlewares,
                &format!("routes[{i}].middlewares"),
            ));
        }
        out
    }

    /// Checks the whole document and returns every problem found.
    pub fn validate(&self) -> Result<(), ValidationErrors> {
        self.validate_as(false)
    }

    /// [`Self::validate`] for a document this installation stored earlier
    /// (the last known good document, a stored version): what an earlier
    /// build accepted and new writes no longer may does not stop it from
    /// loading when it is harmless (a route named `none`, which
    /// [`Self::warnings`] still reports; a `respond` body with a status
    /// that has none, dropped when the route answers). What would make
    /// the gateway less safe is left out before this check instead
    /// ([`Self::leave_out_unbuilt`]).
    pub fn validate_stored(&self) -> Result<(), ValidationErrors> {
        self.validate_as(true)
    }

    fn validate_as(&self, stored: bool) -> Result<(), ValidationErrors> {
        let mut v = Validator {
            stored,
            ..Validator::default()
        };
        v.document(self);
        // Switching middlewares off must leave a route that is valid as
        // it runs (a quota without the authentication it counts, ...).
        if v.errors.is_empty()
            && let std::borrow::Cow::Owned(eff) = self.without_disabled()
        {
            let mut w = Validator {
                stored,
                ..Validator::default()
            };
            w.document(&eff);
            v.errors.extend(w.errors.into_iter().map(|e| ConfigError {
                path: e.path,
                message: format!("{} (with the disabled middlewares switched off)", e.message),
            }));
        }
        if v.errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(v.errors))
        }
    }
}

/// Combinations that are valid but leave middlewares without effect: a
/// redirect answers every request it sees, so what follows never runs.
fn order_warnings(m: &Middlewares, p: &str) -> Vec<ConfigError> {
    let mut out = Vec::new();
    if !m.runs(MiddlewareKind::Redirect) {
        return out;
    }
    let order = m.access_order();
    let after = order
        .iter()
        .position(|s| *s == AccessStep::Redirect)
        .map_or(order.len(), |i| i + 1);
    let before: Vec<&str> = order[after..].iter().map(|s| s.kind().name()).collect();
    if !before.is_empty() {
        out.push(ConfigError {
            path: format!("{p}.order"),
            message: format!(
                "redirect runs before {}: every client gets the redirect, those checks never run here",
                before.join(", ")
            ),
        });
    }
    let never: Vec<&str> = MiddlewareKind::ALL
        .into_iter()
        .filter(|k| {
            k.phase() > Phase::Access
                && !matches!(
                    k,
                    MiddlewareKind::SecurityHeaders | MiddlewareKind::Errors | MiddlewareKind::Cors
                )
        })
        .filter(|k| m.runs(*k))
        .map(|k| k.name())
        .collect();
    if !never.is_empty() {
        out.push(ConfigError {
            path: format!("{p}.redirect"),
            message: format!(
                "redirect answers every request, so {} never {} on this route",
                never.join(", "),
                if never.len() == 1 { "runs" } else { "run" }
            ),
        });
    }
    out
}

impl Validator {
    /// `order` and `disabled`: every entry once, naming a middleware the
    /// route sets; ordered checks must run in the access phase.
    fn middleware_order(&mut self, p: &str, m: &Middlewares) {
        let mut seen = Vec::new();
        for (i, s) in m.order.iter().enumerate() {
            let at = format!("{p}.order[{i}]");
            let name = s.kind().name();
            if seen.contains(s) {
                self.err(&at, format!("{name} is listed twice"));
                continue;
            }
            seen.push(*s);
            if !m.has(s.kind()) {
                self.err(&at, format!("{name} is not set on this route"));
            } else if m.disabled.contains(&s.kind()) {
                self.err(
                    &at,
                    format!("{name} is disabled; enable it or leave it out of order"),
                );
            } else if !m.in_access(*s) {
                self.err(
                    &at,
                    "a rate limit keyed by consumer or API key counts after authentication and cannot be ordered among the access checks",
                );
            }
        }
        let mut off = Vec::new();
        for (i, k) in m.disabled.iter().enumerate() {
            let at = format!("{p}.disabled[{i}]");
            if off.contains(k) {
                self.err(&at, format!("{} is listed twice", k.name()));
                continue;
            }
            off.push(*k);
            if !m.has(*k) {
                self.err(&at, format!("{} is not set on this route", k.name()));
            }
        }
    }
}

/// The route label of requests that match no route (metrics, live
/// traffic), so no route may be named like it.
pub const UNMATCHED_ROUTE_LABEL: &str = "none";

/// The tenant of the installation's own routes (the admin panel's). A host
/// name one of them has is never answered by another tenant's route for
/// every host, on any listener.
pub const SYSTEM_TENANT: &str = "system";

#[derive(Default)]
struct Validator {
    errors: Vec<ConfigError>,
    /// The document was stored by this installation earlier
    /// ([`GatewayConfig::validate_stored`]): rules added for new writes
    /// only (a route named `none`) are not applied to it.
    stored: bool,
    /// `max_connections` per PHP-FPM address: the gateway keeps one pool
    /// per address, so routes sharing one must agree.
    fpm_limits: BTreeMap<String, Option<u32>>,
    /// Bytes the tables of the routes' expressions take.
    path_tables: usize,
    /// Steps to build them, and which are counted: one that is there twice
    /// is built once.
    path_steps: usize,
    seen_expressions: BTreeSet<String>,
    /// Expressions refused so far.
    refused_expressions: usize,
}

/// Errors listed for one document, and how long each may be: whoever may
/// read can have one checked, and a broken rule can be broken a million
/// times in it.
const MAX_ERRORS: usize = 1_000;
const MAX_ERROR_LEN: usize = 2_000;

/// `text`, cut where it goes on for too long.
fn cut_short(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= MAX_ERROR_LEN {
        return text.into();
    }
    format!("{}…", &text[..text.floor_char_boundary(MAX_ERROR_LEN)]).into()
}

impl Validator {
    /// A route's `retry` and `mirror`.
    fn retry_and_mirror(&mut self, upstreams: &HashMap<&str, &Upstream>, p: &str, r: &Route) {
        use bounds::MAX_METHOD_MATCHES;
        let primary = match &r.action {
            RouteAction::Forward { upstream, .. } => Some(upstream.as_str()),
            _ => None,
        };
        if let Some(t) = &r.retry {
            let at = format!("{p}.retry");
            if primary.is_none() {
                self.err(&at, "retries need a forward action");
            }
            if !(2..=5).contains(&t.attempts) {
                self.err(format!("{at}.attempts"), "must be between 2 and 5");
            }
            if t.methods.is_empty() {
                self.err(format!("{at}.methods"), "must list at least one method");
            }
            if t.methods.len() > MAX_METHOD_MATCHES {
                self.err(
                    format!("{at}.methods"),
                    format!("at most {MAX_METHOD_MATCHES} methods"),
                );
            }
            for (j, m) in t.methods.iter().enumerate() {
                if !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE") {
                    self.err(
                        format!("{at}.methods[{j}]"),
                        format!("{m:?} is not retried: only idempotent methods (GET, HEAD, OPTIONS, PUT, DELETE) may be"),
                    );
                }
            }
            if t.statuses.len() > 16 {
                self.err(format!("{at}.statuses"), "at most 16 statuses");
            }
            for (j, code) in t.statuses.iter().enumerate() {
                if !(*code == 429 || (500..=599).contains(code)) {
                    self.err(
                        format!("{at}.statuses[{j}]"),
                        "only 429 and 500-599 may be retried",
                    );
                }
            }
            if t.on_timeout && t.per_try_timeout_ms.is_none() {
                self.err(format!("{at}.on_timeout"), "needs per_try_timeout_ms");
            }
            if !t.on_connect_failure && !t.on_timeout && t.statuses.is_empty() {
                self.err(
                    &at,
                    "retries nothing: enable on_connect_failure, on_timeout or statuses",
                );
            }
            if t.per_try_timeout_ms
                .is_some_and(|v| !(100..=60_000).contains(&v))
            {
                self.err(
                    format!("{at}.per_try_timeout_ms"),
                    "must be between 100 and 60000",
                );
            }
            if t.deadline_ms.is_some_and(|v| !(100..=300_000).contains(&v)) {
                self.err(
                    format!("{at}.deadline_ms"),
                    "must be between 100 and 300000",
                );
            }
            if t.backoff_ms > 5_000 {
                self.err(format!("{at}.backoff_ms"), "must be at most 5000");
            }
            if t.max_backoff_ms > 10_000 || t.max_backoff_ms < t.backoff_ms {
                self.err(
                    format!("{at}.max_backoff_ms"),
                    "must be at least backoff_ms and at most 10000",
                );
            }
            if !(1..=100).contains(&t.budget_percent) {
                self.err(format!("{at}.budget_percent"), "must be between 1 and 100");
            }
            if t.min_retries_per_second > 1_000 {
                self.err(
                    format!("{at}.min_retries_per_second"),
                    "must be at most 1000",
                );
            }
        }
        if let Some(m) = &r.mirror {
            let at = format!("{p}.mirror");
            // Copies leave before the WAF has judged the request: a blocked
            // attack would still reach the mirror (often the same app and
            // database).
            if r.waf.as_ref().is_some_and(|w| w.is_on()) {
                self.err(
                    &at,
                    "a route behind the WAF cannot be mirrored: copies would skip its inspection",
                );
            }
            match primary {
                None => self.err(&at, "mirroring needs a forward action"),
                Some(up) if up == m.upstream => self.err(
                    format!("{at}.upstream"),
                    "must differ from the route's own upstream",
                ),
                Some(_) => match upstreams.get(m.upstream.as_str()) {
                    None => self.err(
                        format!("{at}.upstream"),
                        format!("unknown upstream '{}'", m.upstream),
                    ),
                    Some(u) if u.tenant != r.tenant => self.err(
                        format!("{at}.upstream"),
                        format!("upstream '{}' belongs to another tenant", m.upstream),
                    ),
                    Some(_) => {}
                },
            }
            if !(1..=100).contains(&m.percent) {
                self.err(format!("{at}.percent"), "must be between 1 and 100");
            }
            if m.methods.is_empty() {
                self.err(format!("{at}.methods"), "must list at least one method");
            }
            if m.methods.len() > MAX_METHOD_MATCHES {
                self.err(
                    format!("{at}.methods"),
                    format!("at most {MAX_METHOD_MATCHES} methods"),
                );
            }
            for (j, meth) in m.methods.iter().enumerate() {
                match meth.as_str() {
                    "GET" | "HEAD" | "OPTIONS" => {}
                    "POST" | "PUT" | "PATCH" | "DELETE" if m.allow_writes => {}
                    "POST" | "PUT" | "PATCH" | "DELETE" => self.err(
                        format!("{at}.methods[{j}]"),
                        format!("{meth} sends writes to the mirror: set allow_writes to confirm"),
                    ),
                    _ => self.err(
                        format!("{at}.methods[{j}]"),
                        format!("{meth:?} cannot be mirrored"),
                    ),
                }
            }
            if !(1..=1_048_576).contains(&m.max_body_bytes) {
                self.err(
                    format!("{at}.max_body_bytes"),
                    "must be between 1 and 1048576",
                );
            }
            if !(100..=30_000).contains(&m.timeout_ms) {
                self.err(format!("{at}.timeout_ms"), "must be between 100 and 30000");
            }
            if !(1..=1_024).contains(&m.max_in_flight) {
                self.err(format!("{at}.max_in_flight"), "must be between 1 and 1024");
            }
            if m.exclude_headers.len() > 64 {
                self.err(format!("{at}.exclude_headers"), "at most 64 headers");
            }
            for (j, h) in m.exclude_headers.iter().enumerate() {
                if h.is_empty()
                    || !h.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                    })
                {
                    self.err(
                        format!("{at}.exclude_headers[{j}]"),
                        "a lower-case header name",
                    );
                }
            }
        }
    }

    fn err(&mut self, path: impl Into<String>, message: impl Into<String>) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(ConfigError {
                path: cut_short(&path.into()).into_owned(),
                message: cut_short(&message.into()).into_owned(),
            });
        }
    }

    /// Whether the routes are few and short enough to look at each: what
    /// they have in common is looked for by host and listener.
    fn places(&mut self, c: &GatewayConfig) -> bool {
        use bounds::{MAX_HOSTS_PER_ROUTE, MAX_LISTENERS, MAX_PLACES};
        let http = c.routes.iter().enumerate();
        let http = http.map(|(i, r)| ("routes", i, &r.listeners, "hosts", &r.hosts));
        let tcp = c.tcp_routes.iter().enumerate();
        let tcp = tcp.map(|(i, r)| ("tcp_routes", i, &r.listeners, "sni", &r.sni));
        let none = Vec::new();
        let udp = c.udp_routes.iter().enumerate();
        let udp = udp.map(|(i, r)| ("udp_routes", i, &r.listeners, "", &none));
        let before = self.errors.len();
        let mut places = 0usize;
        for (list, i, listeners, field, hosts) in http.chain(tcp).chain(udp) {
            if listeners.len() > MAX_LISTENERS {
                self.err(
                    format!("{list}[{i}].listeners"),
                    format!("at most {MAX_LISTENERS} listeners"),
                );
            }
            if hosts.len() > MAX_HOSTS_PER_ROUTE {
                self.err(
                    format!("{list}[{i}].{field}"),
                    format!("more than {MAX_HOSTS_PER_ROUTE} hosts"),
                );
            }
            places = places.saturating_add(listeners.len().saturating_mul(hosts.len().max(1)));
        }
        if places > MAX_PLACES {
            self.err(
                "routes",
                format!(
                    "the hosts of all routes, counted once for each listener they are on, are {places}; at most {MAX_PLACES}"
                ),
            );
        }
        self.errors.len() == before
    }

    /// The propagation wait and check of a DNS-01 publisher at `at`.
    fn propagation(&mut self, at: &str, seconds: u32, check: Option<&PropagationCheck>) {
        if seconds > 600 {
            self.err(format!("{at}.propagation_seconds"), "must be at most 600");
        }
        if let Some(p) = check {
            for (field, n) in [
                ("resolvers", p.resolvers.len()),
                ("nameservers", p.nameservers.len()),
            ] {
                if n > MAX_CHECK_SERVERS {
                    self.err(
                        format!("{at}.propagation_check.{field}"),
                        format!("at most {MAX_CHECK_SERVERS} servers"),
                    );
                }
            }
            if p.nameserver_port == 0
                || p.resolvers
                    .iter()
                    .chain(&p.nameservers)
                    .any(|a| a.port() == 0)
            {
                self.err(format!("{at}.propagation_check"), "ports must not be 0");
            }
            if seconds == 0 || seconds > 300 {
                self.err(
                    format!("{at}.propagation_seconds"),
                    "must be 1-300 with propagation_check (the longest wait, within the order's limit)",
                );
            }
        }
    }

    fn id(&mut self, path: &str, value: &str) {
        if !is_valid_id(value) {
            self.err(
                path,
                format!(
                    "must be 1-{} characters of a-z, 0-9, '.', '_' or '-', starting with a letter or digit",
                    bounds::MAX_ID_LEN
                ),
            );
        }
    }

    fn document(&mut self, c: &GatewayConfig) {
        use bounds::*;
        let protection = c.limits.protection;
        if c.version != SCHEMA_VERSION {
            self.err(
                "version",
                format!(
                    "unsupported schema version {} (expected {SCHEMA_VERSION})",
                    c.version
                ),
            );
            return;
        }
        if let Some(r) = &c.revision
            && (r.is_empty() || r.len() > MAX_REVISION_LEN || r.chars().any(char::is_control))
        {
            self.err("revision", "must be 1-128 printable characters");
        }
        for (what, n, max) in [
            ("listeners", c.listeners.len(), MAX_LISTENERS),
            ("certificates", c.certificates.len(), MAX_CERTIFICATES),
            ("upstreams", c.upstreams.len(), MAX_UPSTREAMS),
            ("routes", c.routes.len(), MAX_ROUTES),
            ("tcp_routes", c.tcp_routes.len(), MAX_TCP_ROUTES),
            ("udp_routes", c.udp_routes.len(), MAX_UDP_ROUTES),
        ] {
            if n > max {
                self.err(what, format!("{n} entries exceed the limit of {max}"));
                return;
            }
        }
        if !self.places(c) {
            return;
        }
        self.limits(&c.limits);
        if c.certificate_watch_interval_ms != 0
            && !(1_000..=3_600_000).contains(&c.certificate_watch_interval_ms)
        {
            self.err(
                "certificate_watch_interval_ms",
                "must be 0 (off) or between 1000 and 3600000",
            );
        }
        if let Some(s) = &c.security_headers {
            self.security_headers("security_headers", s);
        }
        if let Some(a) = &c.acme {
            self.acme(c, a);
        }
        self.cache(c);
        self.geoip(c);
        self.cluster(c);
        self.api_gateway(c);
        self.forward_auth_upstreams(c);
        self.client_certificate_listeners(c);
        // Without the AI Gateway in this build, `modules` refuses every
        // use of it with one message instead of checking the details.
        if ModuleId::AiGateway.built() {
            self.ai_gateway(c);
        }
        self.waf(c);
        self.modules(c);
        let names = c.target_names().len();
        if names > MAX_TARGET_NAMES {
            self.err(
                "upstreams",
                format!("{names} distinct target names exceed the limit of {MAX_TARGET_NAMES}"),
            );
        }
        if !(500..=3_600_000).contains(&c.resolver.refresh_ms) {
            self.err("resolver.refresh_ms", "must be between 500 and 3600000");
        }
        if !(100..=30_000).contains(&c.resolver.timeout_ms) {
            self.err("resolver.timeout_ms", "must be between 100 and 30000");
        }

        let mut listener_names = HashMap::new();
        let listener_numbers: HashMap<&str, u32> = (c.listeners.iter())
            .map(|l| l.name.as_str())
            .zip(0..)
            .collect();
        let mut addresses = BTreeSet::new();
        for (i, l) in c.listeners.iter().enumerate() {
            let p = format!("listeners[{i}]");
            self.id(&format!("{p}.name"), &l.name);
            if listener_names.insert(l.name.as_str(), l.protocol).is_some() {
                self.err(
                    format!("{p}.name"),
                    format!("duplicate listener '{}'", l.name),
                );
            }
            if l.trusted_proxies.len() > bounds::MAX_TRUSTED_PROXIES {
                self.err(
                    format!("{p}.trusted_proxies"),
                    format!("more than {} entries", bounds::MAX_TRUSTED_PROXIES),
                );
            }
            // A stored document never gets here with such ranges and no
            // `trust_all_peers`: it is served trusting no proxy on this
            // listener instead ([`GatewayConfig::leave_out_unbuilt`]).
            let mut everyone = false;
            let mut narrow = Vec::new();
            for (j, e) in l.trusted_proxies.iter().enumerate() {
                match parse_cidr(e) {
                    Err(why) => self.err(format!("{p}.trusted_proxies[{j}]"), why),
                    Ok((network, prefix)) if trusts_nearly_everyone(network, prefix) => {
                        everyone = true;
                        if !l.trust_all_peers {
                            self.err(
                                format!("{p}.trusted_proxies[{j}]"),
                                format!(
                                    "'{e}' trusts every peer or most of them: anyone who connects could name any client address; list the proxies' own addresses or ranges, or set trust_all_peers on a listener only the proxy can reach"
                                ),
                            );
                        }
                    }
                    Ok(range) => narrow.push(range),
                }
            }
            if !everyone && trust_nearly_everyone_together(narrow) {
                everyone = true;
                if !l.trust_all_peers {
                    self.err(
                        format!("{p}.trusted_proxies"),
                        "the ranges together trust a sixteenth of all addresses or more (as much as a /4): anyone who connects could name any client address; list the proxies' own addresses or ranges, or set trust_all_peers on a listener only the proxy can reach",
                    );
                }
            }
            if l.trust_all_peers && !everyone {
                self.err(
                    format!("{p}.trust_all_peers"),
                    "is set, but no trusted_proxies entry covers every address; remove it",
                );
            }
            if let Some(h3) = &l.http3 {
                if l.protocol != ListenerProtocol::Https {
                    self.err(
                        format!("{p}.http3"),
                        "only https listeners can serve HTTP/3",
                    );
                }
                if h3.advertise_port == Some(0) {
                    self.err(format!("{p}.http3.advertise_port"), "must not be 0");
                }
            }
            if l.proxy_protocol && l.trusted_proxies.is_empty() {
                self.err(
                    format!("{p}.proxy_protocol"),
                    "needs trusted_proxies (a PROXY header is believed only from them)",
                );
            }
            let udp = l.protocol == ListenerProtocol::Udp;
            if udp && !l.trusted_proxies.is_empty() {
                self.err(
                    format!("{p}.trusted_proxies"),
                    "a udp listener takes the client from the datagram; nothing in it could name another",
                );
            }
            // Port 0 asks the OS for a free port, so it cannot clash.
            // (TCP and UDP have ports of their own; HTTP/3 takes both.)
            let twice = !udp && !addresses.insert((false, l.address))
                || (udp || l.http3.is_some()) && !addresses.insert((true, l.address));
            if l.address.port() != 0 && twice {
                self.err(
                    format!("{p}.address"),
                    format!("address {} is used twice", l.address),
                );
            }
        }
        let has_https = c
            .listeners
            .iter()
            .any(|l| l.protocol == ListenerProtocol::Https);
        let ends_tls = c.tcp_routes.iter().any(|r| r.tls.is_some());
        let acme_certs = c.acme.as_ref().map_or(0, |a| a.certificates.len());
        if has_https && c.certificates.is_empty() && acme_certs == 0 {
            self.err(
                "certificates",
                "an https listener needs at least one certificate",
            );
        } else if ends_tls && c.certificates.is_empty() && acme_certs == 0 {
            self.err("certificates", "a tcp route with tls needs a certificate");
        }

        let mut cert_names = BTreeSet::new();
        let mut cert_hosts = BTreeSet::new();
        let mut defaults = 0;
        for (i, cert) in c.certificates.iter().enumerate() {
            let p = format!("certificates[{i}]");
            self.id(&format!("{p}.name"), &cert.name);
            if !cert_names.insert(cert.name.as_str()) {
                self.err(
                    format!("{p}.name"),
                    format!("duplicate certificate '{}'", cert.name),
                );
            }
            if cert.hosts.is_empty() && !cert.default {
                self.err(
                    format!("{p}.hosts"),
                    "must list at least one host unless the certificate is the default",
                );
            }
            if cert.hosts.len() > MAX_HOSTS_PER_CERTIFICATE {
                self.err(
                    format!("{p}.hosts"),
                    format!("more than {MAX_HOSTS_PER_CERTIFICATE} hosts"),
                );
                continue;
            }
            for (j, h) in cert.hosts.iter().enumerate() {
                if let Err(why) = check_host_pattern(h) {
                    self.err(format!("{p}.hosts[{j}]"), why);
                } else if !cert_hosts.insert(h.as_str()) {
                    self.err(
                        format!("{p}.hosts[{j}]"),
                        format!("host '{h}' is served by another certificate"),
                    );
                }
            }
            for (field, path) in [("cert_path", &cert.cert_path), ("key_path", &cert.key_path)] {
                self.file_path(&format!("{p}.{field}"), path);
            }
            defaults += usize::from(cert.default);
        }
        if defaults > 1 {
            self.err("certificates", "at most one certificate may be the default");
        }

        let mut upstreams: HashMap<&str, &Upstream> = HashMap::new();
        for (i, u) in c.upstreams.iter().enumerate() {
            let p = format!("upstreams[{i}]");
            self.id(&format!("{p}.id"), &u.id);
            self.id(&format!("{p}.tenant"), &u.tenant);
            if upstreams.insert(u.id.as_str(), u).is_some() {
                self.err(format!("{p}.id"), format!("duplicate upstream '{}'", u.id));
            }
            self.upstream(&p, u, protection);
        }
        for (i, u) in c.upstreams.iter().enumerate() {
            let Some(fb) = &u.fallback else { continue };
            let p = format!("upstreams[{i}].fallback");
            match upstreams.get(fb.as_str()) {
                None => self.err(p, format!("unknown upstream '{fb}'")),
                Some(f) if f.id == u.id => self.err(p, "an upstream cannot be its own fallback"),
                Some(f) if f.tenant != u.tenant => {
                    self.err(p, format!("upstream '{fb}' belongs to another tenant"));
                }
                Some(f) if f.fallback.is_some() => {
                    self.err(p, format!("upstream '{fb}' has a fallback itself"));
                }
                Some(_) => {}
            }
        }

        let mut route_ids = BTreeSet::new();
        // host pattern -> tenant that owns it.
        let mut host_owner: BTreeMap<&str, &str> = BTreeMap::new();
        // (listener, host, path prefix, priority) must be unique: two routes
        // with the same key would be ordered only by id, which hides mistakes.
        // What a route asks of a request besides its host has a number, so
        // that the entries are small.
        let mut asked = BTreeMap::new();
        let mut hosts_seen: HashMap<&str, usize> = HashMap::new();
        let mut match_keys = HashSet::new();
        let mut error_bytes = 0usize;
        for (i, r) in c.routes.iter().enumerate() {
            let p = format!("routes[{i}]");
            self.id(&format!("{p}.id"), &r.id);
            if r.id == UNMATCHED_ROUTE_LABEL && !self.stored {
                self.err(
                    format!("{p}.id"),
                    "route 'none': the id 'none' is reserved (requests that match no route are counted as route `none` in metrics and live traffic); rename the route",
                );
            }
            self.id(&format!("{p}.tenant"), &r.tenant);
            if !route_ids.insert(r.id.as_str()) {
                self.err(format!("{p}.id"), format!("duplicate route '{}'", r.id));
            }
            if r.listeners.is_empty() {
                self.err(format!("{p}.listeners"), "must name at least one listener");
            }
            for (j, l) in r.listeners.iter().enumerate() {
                match listener_names.get(l.as_str()) {
                    None => self.err(
                        format!("{p}.listeners[{j}]"),
                        format!("unknown listener '{l}'"),
                    ),
                    Some(ListenerProtocol::Tcp) => self.err(
                        format!("{p}.listeners[{j}]"),
                        format!("listener '{l}' is a tcp listener; use tcp_routes"),
                    ),
                    Some(ListenerProtocol::Udp) => self.err(
                        format!("{p}.listeners[{j}]"),
                        format!("listener '{l}' is a udp listener; use udp_routes"),
                    ),
                    Some(_) => {}
                }
            }
            if r.hosts.is_empty() {
                self.err(format!("{p}.hosts"), "must list at least one host");
            }
            self.header_matches(&p, &r.headers);
            self.query_matches(&p, &r.query);
            self.method_matches(&p, &r.methods);
            if let Some(l) = &r.limits {
                self.concurrency(
                    &format!("{p}.limits"),
                    "max_in_flight",
                    l.max_in_flight,
                    l.max_queue,
                    l.queue_timeout_ms,
                    l.protection.unwrap_or(protection).route().is_some(),
                );
                if l.max_request_body_bytes.is_some_and(|m| m > MAX_BODY_LIMIT) {
                    self.err(
                        format!("{p}.limits.max_request_body_bytes"),
                        format!("must be between 0 and {MAX_BODY_LIMIT}"),
                    );
                }
            }
            self.retry_and_mirror(&upstreams, &p, r);
            self.middlewares(&p, &r.middlewares);
            if let Some(e) = &r.middlewares.errors {
                error_bytes += e.pages.values().map(String::len).sum::<usize>();
            }
            if !r.middlewares.is_empty()
                && !matches!(
                    r.action,
                    RouteAction::Forward { .. }
                        | RouteAction::Static(_)
                        | RouteAction::Php(_)
                        | RouteAction::Respond { .. }
                        | RouteAction::Redirect { .. }
                        | RouteAction::Ai(_)
                )
            {
                self.err(
                    format!("{p}.middlewares"),
                    "redirect_https routes cannot have middlewares",
                );
            }
            if r.middlewares.browser_cache.is_some()
                && !matches!(
                    r.action,
                    RouteAction::Forward { .. } | RouteAction::Static(_) | RouteAction::Php(_)
                )
            {
                self.err(
                    format!("{p}.middlewares.browser_cache"),
                    "only forward, static and php routes serve assets",
                );
            }
            let next = asked.len();
            let asked = *asked
                .entry((
                    r.path_prefix.as_str(),
                    (r.path_exact, r.path_regex.as_deref()),
                    r.priority,
                    &r.headers,
                    &r.query,
                    &r.methods,
                ))
                .or_insert(next);
            let its_listeners: Vec<(u32, &str)> = (r.listeners.iter())
                .filter_map(|l| Some((*listener_numbers.get(l.as_str())?, l.as_str())))
                .collect();
            for (j, h) in r.hosts.iter().enumerate() {
                if h != "*" {
                    if let Err(why) = check_host_pattern(h) {
                        self.err(format!("{p}.hosts[{j}]"), why);
                        continue;
                    }
                    match host_owner.get(h.as_str()) {
                        Some(owner) if *owner != r.tenant => self.err(
                            format!("{p}.hosts[{j}]"),
                            format!("host '{h}' already belongs to another tenant"),
                        ),
                        _ => {
                            host_owner.insert(h.as_str(), r.tenant.as_str());
                        }
                    }
                }
                let next = hosts_seen.len();
                let host = *hosts_seen.entry(h).or_insert(next);
                let mut twice = None;
                for (n, l) in &its_listeners {
                    if !match_keys.insert((host as u32, asked as u32, *n)) {
                        twice.get_or_insert(l);
                    }
                }
                if let Some(l) = twice {
                    self.err(
                        format!("{p}.hosts[{j}]"),
                        format!(
                            "another route already matches host '{}', path '{}', priority {} and the same headers, query and methods on listener '{l}'",
                            cut_short(h),
                            cut_short(&r.path_prefix),
                            r.priority
                        ),
                    );
                }
            }
            let path = match r.path_prefix.strip_suffix('/') {
                Some(path) if r.path_exact && !path.is_empty() => path,
                _ => &r.path_prefix,
            };
            if let Err(why) = check_path_prefix(path) {
                self.err(format!("{p}.path_prefix"), why);
            }
            if let Some(pattern) = &r.path_regex {
                let at = format!("{p}.path_regex");
                if r.path_exact {
                    self.err(&at, "path_exact already names the whole path");
                }
                self.expression(&at, pattern, path_regex::PathRegex::path_size);
            }
            match &r.action {
                RouteAction::Forward { upstream, rewrite } => {
                    match upstreams.get(upstream.as_str()) {
                        None => self.err(
                            format!("{p}.action.upstream"),
                            format!("unknown upstream '{upstream}'"),
                        ),
                        Some(u) if u.tenant != r.tenant => self.err(
                            format!("{p}.action.upstream"),
                            format!("upstream '{upstream}' belongs to another tenant"),
                        ),
                        Some(_) => {}
                    }
                    if let Some(rewrite) = rewrite {
                        self.rewrite(&format!("{p}.action.rewrite"), rewrite);
                    }
                }
                RouteAction::RedirectHttps { status } => {
                    if ![301, 302, 307, 308].contains(status) {
                        self.err(format!("{p}.action.status"), "must be 301, 302, 307 or 308");
                    }
                }
                RouteAction::Redirect {
                    to,
                    status,
                    keep_query,
                } => {
                    if ![301, 302, 307, 308].contains(status) {
                        self.err(format!("{p}.action.status"), "must be 301, 302, 307 or 308");
                    }
                    if let Err(why) = check_redirect_url(to) {
                        self.err(format!("{p}.action.to"), why);
                    } else if *keep_query && to.contains('#') {
                        self.err(
                            format!("{p}.action.keep_query"),
                            "the query would go after the fragment of 'to'; remove the fragment or keep_query",
                        );
                    }
                    // The target is the document's alone; a header of the
                    // route's could otherwise replace or remove it.
                    if let Some(name) = r
                        .middlewares
                        .response_headers
                        .keys()
                        .find(|k| ruled_header(k).eq_ignore_ascii_case("location"))
                    {
                        self.err(
                            format!("{p}.middlewares.response_headers.{name}"),
                            "a redirect route sets Location from action.to",
                        );
                    }
                }
                RouteAction::Respond { status, body } => {
                    if !(200..=599).contains(status) {
                        self.err(format!("{p}.action.status"), "must be between 200 and 599");
                    }
                    // A redirect without `Location` goes nowhere. Refused
                    // for new writes only, like the body below; a stored
                    // one loads with a warning (see `warnings`).
                    if is_redirect_status(*status) && !self.stored {
                        self.err(
                            format!("{p}.action.status"),
                            format!(
                                "a respond route sends no Location, so {status} would redirect nowhere; use the \"redirect\" action with \"to\""
                            ),
                        );
                    }
                    // A redirect target goes through the "redirect" action,
                    // whose URL is checked; a Location header here would
                    // skip that check. New writes only, like the above.
                    if !self.stored
                        && let Some(name) = r
                            .middlewares
                            .response_headers
                            .keys()
                            .find(|k| ruled_header(k).eq_ignore_ascii_case("location"))
                    {
                        self.err(
                            format!("{p}.middlewares.response_headers.{name}"),
                            "a respond route may not set Location; use the \"redirect\" action with \"to\"",
                        );
                    }
                    // Refused for new writes only: a stored document from an
                    // earlier release may carry such a body, and the gateway
                    // drops it when answering, so it still loads.
                    if body.is_some() && matches!(status, 204 | 205 | 304) && !self.stored {
                        self.err(
                            format!("{p}.action.body"),
                            format!("a {status} response has no body; leave body out"),
                        );
                    }
                    if body
                        .as_ref()
                        .is_some_and(|b| b.len() > bounds::MAX_RESPOND_BODY_BYTES)
                    {
                        self.err(
                            format!("{p}.action.body"),
                            format!("must be at most {} bytes", bounds::MAX_RESPOND_BODY_BYTES),
                        );
                    }
                }
                RouteAction::Static(s) => self.static_site(&format!("{p}.action"), s),
                RouteAction::Php(s) => self.php_site(&format!("{p}.action"), s),
                // Checked with the `ai_gateway` section.
                RouteAction::Ai(_) => {}
            }
        }
        if error_bytes > bounds::MAX_ERROR_PAGES_TOTAL_BYTES {
            self.err(
                "routes",
                format!(
                    "error pages total {error_bytes} bytes, over the limit of {}",
                    bounds::MAX_ERROR_PAGES_TOTAL_BYTES
                ),
            );
        }
        self.tcp_routes(c, &listener_names, &upstreams, &mut host_owner);
        self.udp_routes(c, &listener_names, &upstreams);
        self.addresses(&host_owner);
        self.cross_tenant_wildcards(&host_owner);
    }

    fn tcp_routes<'a>(
        &mut self,
        c: &'a GatewayConfig,
        listener_names: &HashMap<&str, ListenerProtocol>,
        upstreams: &HashMap<&str, &Upstream>,
        host_owner: &mut BTreeMap<&'a str, &'a str>,
    ) {
        let mut ids = BTreeSet::new();
        // (listener, server name or "" for the catch-all) -> taken.
        let mut taken = BTreeSet::new();
        for (i, r) in c.tcp_routes.iter().enumerate() {
            let p = format!("tcp_routes[{i}]");
            self.id(&format!("{p}.id"), &r.id);
            self.id(&format!("{p}.tenant"), &r.tenant);
            if !ids.insert(r.id.as_str()) {
                self.err(format!("{p}.id"), format!("duplicate tcp route '{}'", r.id));
            }
            if r.listeners.is_empty() {
                self.err(format!("{p}.listeners"), "must name at least one listener");
            }
            for (j, l) in r.listeners.iter().enumerate() {
                match listener_names.get(l.as_str()) {
                    None => self.err(
                        format!("{p}.listeners[{j}]"),
                        format!("unknown listener '{l}'"),
                    ),
                    Some(ListenerProtocol::Tcp) => {}
                    Some(_) => self.err(
                        format!("{p}.listeners[{j}]"),
                        format!("listener '{l}' is not a tcp listener"),
                    ),
                }
            }
            for (j, h) in r.sni.iter().enumerate() {
                if let Err(why) = check_host_pattern(h) {
                    self.err(format!("{p}.sni[{j}]"), why);
                    continue;
                }
                match host_owner.get(h.as_str()) {
                    Some(owner) if *owner != r.tenant => self.err(
                        format!("{p}.sni[{j}]"),
                        format!("host '{h}' already belongs to another tenant"),
                    ),
                    _ => {
                        host_owner.insert(h.as_str(), r.tenant.as_str());
                    }
                }
            }
            let names: Vec<&str> = if r.sni.is_empty() {
                vec![""]
            } else {
                r.sni.iter().map(String::as_str).collect()
            };
            for l in &r.listeners {
                for n in &names {
                    if !taken.insert((l.as_str(), *n)) {
                        let what = if n.is_empty() {
                            "a catch-all route".to_owned()
                        } else {
                            format!("a route for '{n}'")
                        };
                        self.err(
                            format!("{p}.sni"),
                            format!("listener '{l}' already has {what}"),
                        );
                    }
                }
            }
            // Bytes passed on as they are get no TLS around them.
            let all = self.raw_upstreams(&p, "tcp", &r.upstream, &r.tenant, upstreams);
            let https = all.iter().find(|u| r.tls.is_none() && u.is_https());
            if let Some(u) = https {
                self.err(
                    format!("{p}.upstream"),
                    format!(
                        "upstream '{}' has https:// targets; a tcp route without tls passes \
                         bytes on without adding TLS, so write its targets as host:port",
                        u.id
                    ),
                );
            }
            if let Some(tls) = &r.tls {
                if tls.alpn.len() > bounds::MAX_ALPN {
                    self.err(
                        format!("{p}.tls.alpn"),
                        format!("at most {} protocol names", bounds::MAX_ALPN),
                    );
                }
                for (j, name) in tls.alpn.iter().enumerate() {
                    let fits = (1..=255).contains(&name.len());
                    if !fits || !name.bytes().all(|b| b.is_ascii_graphic()) {
                        self.err(
                            format!("{p}.tls.alpn[{j}]"),
                            "a protocol name of 1 to 255 characters, such as postgresql",
                        );
                    }
                }
            }
            self.raw_idle(&p, r.idle_timeout_seconds);
        }
    }

    /// Udp routes: like tcp ones, with one route for each listener.
    fn udp_routes(
        &mut self,
        c: &GatewayConfig,
        listener_names: &HashMap<&str, ListenerProtocol>,
        upstreams: &HashMap<&str, &Upstream>,
    ) {
        let mut ids = BTreeSet::new();
        let mut taken = BTreeSet::new();
        for (i, r) in c.udp_routes.iter().enumerate() {
            let p = format!("udp_routes[{i}]");
            self.id(&format!("{p}.id"), &r.id);
            self.id(&format!("{p}.tenant"), &r.tenant);
            if !ids.insert(r.id.as_str()) {
                self.err(format!("{p}.id"), format!("duplicate udp route '{}'", r.id));
            }
            if r.listeners.is_empty() {
                self.err(format!("{p}.listeners"), "must name at least one listener");
            }
            for (j, l) in r.listeners.iter().enumerate() {
                let why = match listener_names.get(l.as_str()) {
                    None => format!("unknown listener '{l}'"),
                    Some(ListenerProtocol::Udp) if taken.insert(l.as_str()) => continue,
                    Some(ListenerProtocol::Udp) => format!("listener '{l}' already has a route"),
                    Some(_) => format!("listener '{l}' is not a udp listener"),
                };
                self.err(format!("{p}.listeners[{j}]"), why);
            }
            let all = self.raw_upstreams(&p, "udp", &r.upstream, &r.tenant, upstreams);
            if let Some(u) = all.iter().find(|u| u.is_https()) {
                self.err(
                    format!("{p}.upstream"),
                    format!(
                        "upstream '{}' has https:// targets; write its targets as host:port",
                        u.id
                    ),
                );
            }
            self.raw_idle(&p, r.idle_timeout_seconds);
        }
    }

    /// The upstream of the `kind` route at `p` and its fallback, if it may
    /// use them: its own tenant's, and reached by address (the relays
    /// connect to nothing else).
    fn raw_upstreams<'a>(
        &mut self,
        p: &str,
        kind: &str,
        id: &str,
        tenant: &str,
        upstreams: &HashMap<&str, &'a Upstream>,
    ) -> Vec<&'a Upstream> {
        let why = match upstreams.get(id) {
            None => format!("unknown upstream '{id}'"),
            Some(u) if u.tenant != tenant => format!("upstream '{id}' belongs to another tenant"),
            Some(u) => {
                // (Whose the fallback is, is checked with the upstream.)
                let fallback = u.fallback.as_ref().and_then(|f| upstreams.get(f.as_str()));
                let all: Vec<&Upstream> =
                    [Some(u), fallback].into_iter().flatten().copied().collect();
                let unix = all.iter().find_map(|u| {
                    let mut targets = u.targets.iter();
                    let at = targets.position(|t| matches!(t.address, TargetAddress::Unix(_)));
                    Some((&u.id, at?))
                });
                match unix {
                    None => return all,
                    Some((id, i)) => format!(
                        "upstream '{id}' has a unix socket target (targets[{i}]); \
                         {kind} routes can only use ip or host targets"
                    ),
                }
            }
        };
        self.err(format!("{p}.upstream"), why);
        Vec::new()
    }

    fn raw_idle(&mut self, p: &str, seconds: u64) {
        if !(1..=86_400).contains(&seconds) {
            self.err(
                format!("{p}.idle_timeout_seconds"),
                "must be between 1 and 86400",
            );
        }
    }

    /// A certificate for an address is validated under its reverse name
    /// (RFC 8738), so that name is of the same tenant, wildcards included.
    fn addresses(&mut self, owners: &BTreeMap<&str, &str>) {
        for (host, tenant) in owners {
            let Some(reverse) = reverse_name(host) else {
                continue;
            };
            let wildcard = reverse
                .split_once('.')
                .map(|(_, parent)| format!("*.{parent}"));
            for name in [Some(reverse), wildcard].into_iter().flatten() {
                if owners.get(name.as_str()).is_some_and(|o| o != tenant) {
                    self.err(
                        "routes",
                        format!(
                            "'{name}' is the reverse name of host '{host}', which belongs to another tenant"
                        ),
                    );
                }
            }
        }
    }

    /// A wildcard owned by one tenant must not cover an exact host owned by
    /// another: whichever route wins, one tenant would see the other's
    /// traffic or certificate decisions.
    fn cross_tenant_wildcards(&mut self, owners: &BTreeMap<&str, &str>) {
        for (host, tenant) in owners {
            if host.starts_with("*.") {
                continue;
            }
            if let Some((_, parent)) = host.split_once('.') {
                let wildcard = format!("*.{parent}");
                if let Some(w_owner) = owners.get(wildcard.as_str())
                    && w_owner != tenant
                {
                    self.err(
                        "routes",
                        format!(
                            "host '{host}' and wildcard '{wildcard}' belong to different tenants"
                        ),
                    );
                }
            }
        }
    }

    fn static_site(&mut self, p: &str, s: &StaticSite) {
        if !s.root.is_absolute() {
            self.err(format!("{p}.root"), "must be an absolute path");
        }
        // Roots are compared as written (the content folder's guard, the
        // panel's protected places, release deletion), so `.` and `..`
        // could make one place look like another.
        if s.root
            .as_os_str()
            .as_encoded_bytes()
            .split(|b| *b == b'/')
            .any(|c| c == b"." || c == b"..")
        {
            self.err(format!("{p}.root"), "must not contain '.' or '..' parts");
        }
        if s.root.as_os_str().len() > 1_024 {
            self.err(format!("{p}.root"), "longer than 1024 bytes");
        }
        if s.index.len() > 8 {
            self.err(format!("{p}.index"), "at most 8 files");
        }
        for (i, f) in s.index.iter().enumerate() {
            if f.is_empty()
                || f.len() > 255
                || f.starts_with('.')
                || f.contains(['/', '\\', '\0'])
                || f.chars().any(char::is_control)
            {
                self.err(
                    format!("{p}.index[{i}]"),
                    "must be a plain, visible file name",
                );
            }
        }
        if let Some(f) = &s.fallback
            && let Err(why) = check_path_prefix(f)
        {
            self.err(format!("{p}.fallback"), why);
        }
        if let Some(c) = &s.cache_control
            && (c.is_empty()
                || c.len() > 256
                || !c.bytes().all(|b| b == b' ' || b.is_ascii_graphic()))
        {
            self.err(
                format!("{p}.cache_control"),
                "must be 1 to 256 printable ASCII characters",
            );
        }
    }

    fn php_site(&mut self, p: &str, s: &PhpSite) {
        self.static_site(
            p,
            &StaticSite {
                root: s.root.clone(),
                index: s.index.clone(),
                fallback: None,
                cache_control: s.cache_control.clone(),
            },
        );
        if let Some(r) = &s.fpm_root
            && (!r.is_absolute() || r.as_os_str().len() > 1_024)
        {
            self.err(
                format!("{p}.fpm_root"),
                "must be an absolute path of at most 1024 bytes",
            );
        }
        if s.max_connections.is_some_and(|n| !(1..=4_096).contains(&n)) {
            self.err(format!("{p}.max_connections"), "must be between 1 and 4096");
        }
        match self.fpm_limits.get(&s.fpm) {
            Some(n) if *n != s.max_connections => self.err(
                format!("{p}.max_connections"),
                "routes using the same PHP-FPM must set the same max_connections",
            ),
            Some(_) => {}
            None => {
                self.fpm_limits.insert(s.fpm.clone(), s.max_connections);
            }
        }
        match s.fpm.strip_prefix("unix:") {
            Some(path) => {
                if !path.starts_with('/') || path.len() > 107 {
                    self.err(
                        format!("{p}.fpm"),
                        "a unix socket path must be absolute and at most 107 bytes",
                    );
                }
            }
            None => {
                let why = match s.fpm.parse::<TargetAddress>() {
                    Ok(TargetAddress::Https(_)) => Some("FastCGI has no TLS".to_owned()),
                    Ok(_) => None,
                    Err(why) => Some(why),
                };
                if let Some(why) = why {
                    self.err(
                        format!("{p}.fpm"),
                        format!("unix:/path or host:port: {why}"),
                    );
                }
            }
        }
        if let Some(f) = &s.front_controller {
            if let Err(why) = check_path_prefix(f) {
                self.err(format!("{p}.front_controller"), why);
            } else if !f.ends_with(".php") {
                self.err(format!("{p}.front_controller"), "must be a .php file");
            }
        }
        if s.no_php_under.len() > 32 {
            self.err(format!("{p}.no_php_under"), "at most 32 prefixes");
        }
        for (i, d) in s.no_php_under.iter().enumerate() {
            if let Err(why) = check_path_prefix(d) {
                self.err(format!("{p}.no_php_under[{i}]"), why);
            }
        }
        if !(1_000..=3_600_000).contains(&s.timeout_ms) {
            self.err(
                format!("{p}.timeout_ms"),
                "must be between 1000 and 3600000",
            );
        }
    }

    /// A concurrency limit with its queue: the queue needs the limit.
    fn concurrency(
        &mut self,
        p: &str,
        max_field: &str,
        max: Option<u32>,
        max_queue: Option<u32>,
        queue_timeout_ms: Option<u64>,
        profile_max: bool,
    ) {
        if max.is_some_and(|m| m > 1_000_000) {
            self.err(
                format!("{p}.{max_field}"),
                "must be between 0 (off) and 1000000",
            );
        }
        if let Some(q) = max_queue {
            if q > 1_000_000 {
                self.err(format!("{p}.max_queue"), "must be between 0 and 1000000");
            } else if q > 0 && max.map_or(!profile_max, |m| m == 0) {
                self.err(
                    format!("{p}.max_queue"),
                    format!("needs {max_field}: a queue waits for a place under that limit"),
                );
            }
        }
        if queue_timeout_ms.is_some_and(|t| !(1..=600_000).contains(&t)) {
            self.err(
                format!("{p}.queue_timeout_ms"),
                "must be between 1 and 600000",
            );
        }
    }

    fn limits(&mut self, l: &Limits) {
        let checks: [(&str, u64, u64, u64); 11] = [
            (
                "request_body_timeout_ms",
                l.request_body_timeout_ms,
                1_000,
                86_400_000,
            ),
            (
                "max_connections_per_client",
                u64::from(l.max_connections_per_client),
                0,
                1_000_000,
            ),
            (
                "max_requests_per_client",
                u64::from(l.max_requests_per_client.unwrap_or(0)),
                0,
                1_000_000,
            ),
            ("min_response_rate", l.min_response_rate, 0, 1 << 30),
            (
                "request_body_idle_timeout_ms",
                l.request_body_idle_timeout_ms,
                100,
                3_600_000,
            ),
            ("min_request_body_rate", l.min_request_body_rate, 0, 1 << 30),
            (
                "max_connections_per_listener",
                u64::from(l.max_connections_per_listener),
                1,
                1_000_000,
            ),
            (
                "max_request_body_bytes",
                l.max_request_body_bytes,
                0,
                MAX_BODY_LIMIT,
            ),
            (
                "request_header_timeout_ms",
                l.request_header_timeout_ms,
                100,
                600_000,
            ),
            (
                "tls_handshake_timeout_ms",
                l.tls_handshake_timeout_ms,
                100,
                600_000,
            ),
            (
                "max_request_headers",
                u64::from(l.max_request_headers),
                8,
                1_000,
            ),
        ];
        for (field, value, min, max) in checks {
            if value < min || value > max {
                self.err(
                    format!("limits.{field}"),
                    format!("must be between {min} and {max}"),
                );
            }
        }
        if let Some(b) = l.max_request_head_bytes
            && !(MIN_REQUEST_HEAD_BYTES..=MAX_REQUEST_HEAD_BYTES).contains(&b)
        {
            self.err(
                "limits.max_request_head_bytes",
                format!(
                    "must be between {MIN_REQUEST_HEAD_BYTES} and {MAX_REQUEST_HEAD_BYTES} (hyper's smallest read buffer is 8192 bytes)"
                ),
            );
        }
        if l.max_connections.is_some_and(|m| m > 10_000_000) {
            self.err(
                "limits.max_connections",
                "must be between 0 (off) and 10000000",
            );
        }
        if l.max_in_flight_per_tenant.is_some_and(|m| m > 1_000_000) {
            self.err(
                "limits.max_in_flight_per_tenant",
                "must be between 0 (off) and 1000000",
            );
        }
        if let Some(m) = &l.memory_shedding {
            if !(2..=99).contains(&m.high_percent) {
                self.err(
                    "limits.memory_shedding.high_percent",
                    "must be between 2 and 99",
                );
            }
            if m.low_percent == 0 || m.low_percent >= m.high_percent {
                self.err(
                    "limits.memory_shedding.low_percent",
                    "must be at least 1 and below high_percent",
                );
            }
            if !(100..=60_000).contains(&m.interval_ms) {
                self.err(
                    "limits.memory_shedding.interval_ms",
                    "must be between 100 and 60000",
                );
            }
            if m.limit_bytes
                .is_some_and(|b| !(16 << 20..=1 << 50).contains(&b))
            {
                self.err(
                    "limits.memory_shedding.limit_bytes",
                    "must be between 16 MiB (16777216) and 1 PiB",
                );
            }
        }
        if l.tenant_in_flight.len() > 10_000 {
            self.err("limits.tenant_in_flight", "at most 10000 tenants");
        }
        for (t, n) in &l.tenant_in_flight {
            if !is_valid_id(t) {
                self.err(
                    format!("limits.tenant_in_flight.{t}"),
                    "must be a valid tenant identifier",
                );
            } else if *n > 1_000_000 {
                self.err(
                    format!("limits.tenant_in_flight.{t}"),
                    "must be between 0 (no limit) and 1000000",
                );
            }
        }
        for (field, value) in [
            ("idle_connection_timeout_ms", l.idle_connection_timeout_ms),
            ("client_write_timeout_ms", l.client_write_timeout_ms),
        ] {
            if value != 0 && !(100..=86_400_000).contains(&value) {
                self.err(
                    format!("limits.{field}"),
                    "must be 0 (off) or between 100 and 86400000",
                );
            }
        }
        let t = l.tunnel_idle_timeout_ms;
        if t != 0 && !(1_000..=86_400_000).contains(&t) {
            self.err(
                "limits.tunnel_idle_timeout_ms",
                "must be 0 (off) or between 1000 and 86400000",
            );
        }
    }

    fn acme(&mut self, c: &GatewayConfig, a: &Acme) {
        use bounds::*;
        if !a.directory_url.starts_with("https://")
            || a.directory_url.len() > 2_048
            || a.directory_url.bytes().any(|b| !b.is_ascii_graphic())
        {
            self.err("acme.directory_url", "must be an https:// URL");
        }
        // Refused for new writes only: a stored document from an earlier
        // release may name one and still loads; the gateway never shows
        // the user information (`url_without_userinfo`).
        if url_has_userinfo(&a.directory_url) && !self.stored {
            self.err(
                "acme.directory_url",
                "must not carry a user name or password (`user:password@` before the host): ACME authenticates with the account key; remove it",
            );
        }
        if !a.agree_to_terms {
            self.err(
                "acme.agree_to_terms",
                "must be true: certificates are issued under the CA's terms of service",
            );
        }
        if a.contact.len() > MAX_ACME_CONTACTS {
            self.err(
                "acme.contact",
                format!("at most {MAX_ACME_CONTACTS} contacts"),
            );
        }
        for (i, m) in a.contact.iter().enumerate() {
            let ok = m.strip_prefix("mailto:").is_some_and(|addr| {
                addr.len() <= 254
                    && addr
                        .split_once('@')
                        .is_some_and(|(l, d)| !l.is_empty() && is_dns_name(d))
                    && addr
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b",;<>\"".contains(&b))
            });
            if !ok {
                self.err(format!("acme.contact[{i}]"), "must be a mailto: address");
            }
        }
        self.file_path("acme.storage_dir", &a.storage_dir);
        if let Some(p) = &a.ca_bundle {
            self.file_path("acme.ca_bundle", p);
        }
        if !(1..=60).contains(&a.renew_before_days) {
            self.err("acme.renew_before_days", "must be between 1 and 60");
        }
        if a.certificates.len() > MAX_ACME_CERTIFICATES {
            self.err(
                "acme.certificates",
                format!("more than {MAX_ACME_CERTIFICATES} certificates"),
            );
            return;
        }
        let wants = |ch| a.certificates.iter().any(|x| x.challenge == ch);
        if let Some(h) = &a.dns_hook {
            let rest = h
                .endpoint
                .strip_prefix("https://")
                .or_else(|| h.endpoint.strip_prefix("http://"));
            let authority = rest.map(|r| r.split('/').next().unwrap_or(""));
            if rest.is_none()
                || authority.is_none_or(|x| x.is_empty() || x.contains('@'))
                || h.endpoint.len() > 2_048
                || h.endpoint.contains(['?', '#'])
                || h.endpoint.bytes().any(|b| !b.is_ascii_graphic())
            {
                self.err(
                    "acme.dns_hook.endpoint",
                    "must be an http:// or https:// URL without credentials, query or fragment",
                );
            }
            if h.username.is_empty()
                || h.username.len() > 64
                || h.username
                    .bytes()
                    .any(|b| !b.is_ascii_graphic() || b == b':')
            {
                self.err(
                    "acme.dns_hook.username",
                    "must be 1-64 printable characters without ':'",
                );
            }
            self.file_path("acme.dns_hook.password_file", &h.password_file);
            self.propagation(
                "acme.dns_hook",
                h.propagation_seconds,
                h.propagation_check.as_ref(),
            );
        }
        if let Some(p) = &a.dns_provider {
            if a.dns_hook.is_some() {
                self.err(
                    "acme.dns_provider",
                    "give dns_hook or dns_provider, not both",
                );
            }
            self.file_path("acme.dns_provider.api_token_file", &p.api_token_file);
            if let Some(z) = &p.zone_id {
                if p.provider != DnsProviderKind::Cloudflare {
                    self.err(
                        "acme.dns_provider.zone_id",
                        "is for cloudflare; give the zone's name in zone",
                    );
                } else if z.is_empty()
                    || z.len() > 64
                    || !z.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    self.err(
                        "acme.dns_provider.zone_id",
                        "must be 1-64 letters and digits",
                    );
                }
            }
            if let Some(z) = &p.zone {
                let label = |l: &str| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                };
                if z.len() > 253 || z.split('.').count() < 2 || !z.split('.').all(label) {
                    self.err(
                        "acme.dns_provider.zone",
                        "must be a lowercase domain name such as example.com",
                    );
                }
            }
            let rfc2136 = p.provider == DnsProviderKind::Rfc2136;
            let acme_dns = p.provider == DnsProviderKind::AcmeDns;
            match &p.server {
                Some(_) if !rfc2136 => self.err(
                    "acme.dns_provider.server",
                    "is for rfc2136; the others have an API (api_url)",
                ),
                None if rfc2136 => self.err(
                    "acme.dns_provider.server",
                    "rfc2136 needs the name server that takes the updates",
                ),
                Some(s) if dns_server(s).is_none() => self.err(
                    "acme.dns_provider.server",
                    "must be a host name or address, with or without a port",
                ),
                _ => {}
            }
            if acme_dns && p.zone.is_some() {
                self.err(
                    "acme.dns_provider.zone",
                    "acme-dns has no zones: its file says where each name's records go",
                );
            }
            if acme_dns && p.api_url.is_none() {
                self.err(
                    "acme.dns_provider.api_url",
                    "acme_dns needs the address of your acme-dns server's API",
                );
            }
            if rfc2136 && p.api_url.is_some() {
                self.err(
                    "acme.dns_provider.api_url",
                    "rfc2136 has no API; give the name server in server",
                );
            }
            if let Some(u) = &p.api_url {
                let loopback_http = u.strip_prefix("http://").is_some_and(|r| {
                    let host = r.split(['/', ':']).next().unwrap_or("");
                    host == "127.0.0.1" || host == "localhost" || r.starts_with("[::1]")
                });
                let rest = u.strip_prefix("https://");
                if !(loopback_http || rest.is_some_and(|r| !r.is_empty()))
                    || u.len() > 2_048
                    || u.contains(['?', '#', '@'])
                    || u.bytes().any(|b| !b.is_ascii_graphic())
                {
                    self.err(
                        "acme.dns_provider.api_url",
                        "must be an https:// URL (http:// only to a loopback address) without credentials, query or fragment",
                    );
                }
            }
            self.propagation(
                "acme.dns_provider",
                p.propagation_seconds,
                p.propagation_check.as_ref(),
            );
        }
        if a.dns_hook.is_none() && a.dns_provider.is_none() && wants(AcmeChallenge::Dns01) {
            self.err(
                "acme.dns_hook",
                "dns-01 certificates need a dns_hook or a dns_provider",
            );
        }
        if wants(AcmeChallenge::Http01)
            && !c
                .listeners
                .iter()
                .any(|l| l.protocol == ListenerProtocol::Http)
        {
            self.err(
                "acme.certificates",
                "HTTP-01 validation needs an http listener reachable on port 80 (tls-alpn-01 needs only port 443)",
            );
        }
        if wants(AcmeChallenge::TlsAlpn01) {
            if !c
                .listeners
                .iter()
                .any(|l| matches!(l.protocol, ListenerProtocol::Https | ListenerProtocol::Tcp))
            {
                self.err(
                    "acme.certificates",
                    "TLS-ALPN-01 validation needs an https or tcp listener reachable on port 443",
                );
            }
            if c.cluster
                .as_ref()
                .is_some_and(|cl| !cl.challenge_peers.is_empty())
            {
                self.err(
                    "acme.certificates",
                    "nodes pass on HTTP-01 validations only: with cluster.challenge_peers use http-01 or dns-01",
                );
            }
        }
        let explicit: BTreeSet<&str> = c
            .certificates
            .iter()
            .flat_map(|x| x.hosts.iter().map(String::as_str))
            .collect();
        let explicit_names: BTreeSet<&str> =
            c.certificates.iter().map(|x| x.name.as_str()).collect();
        let mut names = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for (i, cert) in a.certificates.iter().enumerate() {
            let p = format!("acme.certificates[{i}]");
            self.id(&format!("{p}.name"), &cert.name);
            if !names.insert(cert.name.as_str()) || explicit_names.contains(cert.name.as_str()) {
                self.err(
                    format!("{p}.name"),
                    format!("duplicate certificate '{}'", cert.name),
                );
            }
            if cert.hosts.is_empty() || cert.hosts.len() > MAX_ACME_HOSTS {
                self.err(
                    format!("{p}.hosts"),
                    format!("must list 1 to {MAX_ACME_HOSTS} hosts"),
                );
            }
            for (j, h) in cert.hosts.iter().enumerate() {
                let bare = match (cert.challenge, h.strip_prefix("*.")) {
                    (AcmeChallenge::Dns01, Some(parent)) => parent,
                    _ => h.as_str(),
                };
                if !is_dns_name(bare)
                    || bare.starts_with('*')
                    || bare.parse::<std::net::IpAddr>().is_ok()
                {
                    self.err(
                        format!("{p}.hosts[{j}]"),
                        "must be a DNS name (wildcards only with dns-01)",
                    );
                } else if explicit.contains(h.as_str()) || !hosts.insert(h.as_str()) {
                    self.err(
                        format!("{p}.hosts[{j}]"),
                        format!("host '{h}' is served by another certificate"),
                    );
                }
            }
        }
    }

    fn cluster(&mut self, c: &GatewayConfig) {
        let Some(cl) = &c.cluster else { return };
        if cl.challenge_peers.len() > bounds::MAX_CHALLENGE_PEERS {
            self.err(
                "cluster.challenge_peers",
                format!("at most {} peers", bounds::MAX_CHALLENGE_PEERS),
            );
        }
        let mut seen = BTreeSet::new();
        for (i, a) in cl.challenge_peers.iter().enumerate() {
            let p = format!("cluster.challenge_peers[{i}]");
            if a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast() {
                self.err(&p, "must be a unicast address with a port");
            }
            if !seen.insert(*a) {
                self.err(&p, format!("duplicate peer {a}"));
            }
        }
    }

    fn countries(&mut self, p: &str, c: &Countries) {
        use bounds::MAX_COUNTRIES;
        if c.allow.is_empty() && c.deny.is_empty() {
            self.err(p, "needs at least one country in allow or deny");
        }
        for (name, list) in [("allow", &c.allow), ("deny", &c.deny)] {
            if list.len() > MAX_COUNTRIES {
                self.err(
                    format!("{p}.{name}"),
                    format!("more than {MAX_COUNTRIES} entries"),
                );
            }
            let mut seen = BTreeSet::new();
            for (i, code) in list.iter().enumerate() {
                if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
                    self.err(
                        format!("{p}.{name}[{i}]"),
                        "must be an ISO 3166-1 alpha-2 code in upper case (for example \"IT\")",
                    );
                } else if !seen.insert(code.as_str()) {
                    self.err(format!("{p}.{name}[{i}]"), format!("duplicate {code}"));
                }
            }
        }
        for (i, code) in c.deny.iter().enumerate() {
            if c.allow.contains(code) {
                self.err(
                    format!("{p}.deny[{i}]"),
                    format!("{code} is in allow as well"),
                );
            }
        }
    }

    fn asn(&mut self, p: &str, c: &AsnRule) {
        if c.allow.is_empty() && c.deny.is_empty() {
            self.err(p, "needs at least one AS number in allow or deny");
        }
        for (name, list) in [("allow", &c.allow), ("deny", &c.deny)] {
            if list.len() > blocklist::MAX_ASNS {
                self.err(
                    format!("{p}.{name}"),
                    format!("more than {} entries", blocklist::MAX_ASNS),
                );
            }
            let mut seen = BTreeSet::new();
            for (i, n) in list.iter().enumerate() {
                if *n == 0 {
                    self.err(format!("{p}.{name}[{i}]"), "must not be 0");
                } else if !seen.insert(*n) {
                    self.err(format!("{p}.{name}[{i}]"), format!("duplicate {n}"));
                }
            }
        }
        for (i, n) in c.deny.iter().enumerate() {
            if c.allow.contains(n) {
                self.err(format!("{p}.deny[{i}]"), format!("{n} is in allow as well"));
            }
        }
    }

    fn geoip(&mut self, c: &GatewayConfig) {
        let of = |f: fn(&GeoIp) -> &Option<PathBuf>| c.geoip.as_ref().and_then(|g| f(g).as_ref());
        let (countries, asns) = (of(|g| &g.database), of(|g| &g.asn_database));
        for (at, path) in [("geoip.database", countries), ("geoip.asn_database", asns)] {
            if let Some(p) = path {
                self.file_path(at, p);
            }
        }
        if c.geoip.is_some() && countries.is_none() && asns.is_none() {
            self.err("geoip", "needs database or asn_database");
        }
        for (i, r) in c.routes.iter().enumerate() {
            let p = format!("routes[{i}].middlewares");
            if r.middlewares.countries.is_some() && countries.is_none() {
                self.err(
                    format!("{p}.countries"),
                    "needs the top-level 'geoip' database",
                );
            }
            if r.middlewares.asn.is_some() && asns.is_none() {
                self.err(
                    format!("{p}.asn"),
                    "needs the top-level 'geoip.asn_database'",
                );
            }
        }
        if asns.is_none() && c.blocklist.as_ref().is_some_and(|b| !b.asns.is_empty()) {
            self.err("blocklist.asns", "needs the top-level 'geoip.asn_database'");
        }
        blocklist::validate(c, &mut self.errors);
    }

    fn cache(&mut self, c: &GatewayConfig) {
        if let Some(s) = &c.cache {
            if !(1024 * 1024..=1 << 40).contains(&s.memory_bytes) {
                self.err("cache.memory_bytes", "must be between 1 MiB and 1 TiB");
            }
            if s.max_object_bytes == 0 || s.max_object_bytes > s.memory_bytes / 4 {
                self.err(
                    "cache.max_object_bytes",
                    "must be at least 1 and at most a quarter of memory_bytes",
                );
            }
            if let Some(d) = &s.disk {
                self.file_path("cache.disk.path", &d.path);
                if !(16 * 1024 * 1024..=1 << 44).contains(&d.max_bytes) {
                    self.err("cache.disk.max_bytes", "must be between 16 MiB and 16 TiB");
                }
            }
        }
        for (i, r) in c.routes.iter().enumerate() {
            let Some(policy) = &r.middlewares.cache else {
                continue;
            };
            let p = format!("routes[{i}].middlewares.cache");
            if c.cache.is_none() {
                self.err(&p, "needs the top-level 'cache' settings");
            }
            if !matches!(r.action, RouteAction::Forward { .. } | RouteAction::Php(_)) {
                self.err(&p, "only forward and php routes can be cached");
            }
            self.cache_policy(&p, policy);
        }
    }

    fn cache_policy(&mut self, p: &str, policy: &CachePolicy) {
        {
            if policy.max_ttl_seconds == 0 || policy.max_ttl_seconds > 31_536_000 {
                self.err(
                    format!("{p}.max_ttl_seconds"),
                    "must be between 1 and 31536000",
                );
            }
            if policy.default_ttl_seconds > policy.max_ttl_seconds {
                self.err(
                    format!("{p}.default_ttl_seconds"),
                    "exceeds max_ttl_seconds",
                );
            }
            for (what, v) in [
                (
                    "stale_while_revalidate_seconds",
                    policy.stale_while_revalidate_seconds,
                ),
                ("stale_if_error_seconds", policy.stale_if_error_seconds),
            ] {
                if v > 604_800 {
                    self.err(format!("{p}.{what}"), "at most 604800 (a week)");
                }
            }
            let cookies = policy.bypass_cookies.as_deref().unwrap_or_default();
            for (what, list) in [
                ("bypass_cookies", cookies),
                ("bypass_query", policy.bypass_query.as_slice()),
            ] {
                if list.len() > 64 {
                    self.err(format!("{p}.{what}"), "at most 64 entries");
                }
                for (j, n) in list.iter().enumerate() {
                    if n.is_empty()
                        || n.len() > 128
                        || !n
                            .bytes()
                            .all(|b| b.is_ascii_graphic() && !b";=,".contains(&b))
                    {
                        self.err(
                            format!("{p}.{what}[{j}]"),
                            "must be 1 to 128 visible characters without ';', '=' or ','",
                        );
                    }
                }
            }
            if let Some(list) = &policy.bypass_headers {
                if list.len() > 32 {
                    self.err(format!("{p}.bypass_headers"), "at most 32 entries");
                }
                for (j, n) in list.iter().enumerate() {
                    if n.is_empty() || n.len() > 64 || !n.bytes().all(is_header_name_byte) {
                        self.err(
                            format!("{p}.bypass_headers[{j}]"),
                            "must be a header name of 1 to 64 characters (letters, digits, '-', '_')",
                        );
                    }
                }
            }
            if policy.ignore_query.len() > 64 {
                self.err(format!("{p}.ignore_query"), "at most 64 entries");
            }
            for (j, n) in policy.ignore_query.iter().enumerate() {
                let name = n.strip_suffix('*').unwrap_or(n);
                if name.is_empty()
                    || n.len() > 64
                    || name.contains('*')
                    || n.bytes()
                        .any(|b| !b.is_ascii_graphic() || b"&=".contains(&b))
                {
                    self.err(
                        format!("{p}.ignore_query[{j}]"),
                        "must be 1 to 64 visible characters without '&', '=' or spaces; '*' only as the last character",
                    );
                }
            }
            if !(1..=3_600).contains(&policy.private_max_ttl_seconds) {
                self.err(
                    format!("{p}.private_max_ttl_seconds"),
                    "between 1 and 3600 (an hour)",
                );
            }
            if let Some(w) = &policy.warm {
                if w.paths.len() > 64 {
                    self.err(format!("{p}.warm.paths"), "at most 64 entries");
                }
                for (j, path) in w
                    .paths
                    .iter()
                    .map(|x| (x, true))
                    .chain(w.sitemap.iter().map(|x| (x, false)))
                    .enumerate()
                    .map(|(j, (x, listed))| (if listed { Some(j) } else { None }, x))
                {
                    if !warm_path_ok(path) {
                        let at = match j {
                            Some(j) => format!("{p}.warm.paths[{j}]"),
                            None => format!("{p}.warm.sitemap"),
                        };
                        self.err(
                            at,
                            "must be an absolute path (starting with a single '/', no scheme or host, at most 2048 visible characters)",
                        );
                    }
                }
                if !(1..=2_000).contains(&w.max_urls) {
                    self.err(format!("{p}.warm.max_urls"), "between 1 and 2000");
                }
                if !(1..=8).contains(&w.concurrency) {
                    self.err(format!("{p}.warm.concurrency"), "between 1 and 8");
                }
            }
            if policy.bypass_paths.len() > 64 {
                self.err(format!("{p}.bypass_paths"), "at most 64 entries");
            }
            for (j, b) in policy.bypass_paths.iter().enumerate() {
                if let Err(why) = check_path_prefix(b) {
                    self.err(format!("{p}.bypass_paths[{j}]"), why);
                }
            }
        }
    }

    fn middlewares(&mut self, p: &str, m: &Middlewares) {
        use bounds::*;
        let p = format!("{p}.middlewares");
        self.api_middlewares(&p, m);
        self.forward_auth_settings(&p, m);
        self.middleware_order(&p, m);
        if let Some(e) = &m.errors {
            self.error_pages(&format!("{p}.errors"), e);
        }
        if let Some(g) = &m.login_guard {
            let q = format!("{p}.login_guard");
            // With a password on every request there is something to count
            // on every path.
            let counts = !m.basic_auth.is_empty() || m.ldap.is_some();
            if g.preset.is_none() && g.paths.is_empty() && !counts {
                self.err(&q, "needs a preset or at least one path");
            }
            if g.paths.len() > 32 {
                self.err(format!("{q}.paths"), "more than 32 paths");
            }
            for (i, path) in g.paths.iter().enumerate() {
                if !path.starts_with('/')
                    || path.len() > 1_024
                    || path
                        .bytes()
                        .any(|b| b.is_ascii_control() || b == b' ' || b == b'?')
                {
                    self.err(
                        format!("{q}.paths[{i}]"),
                        "must start with '/', without spaces, query or control characters, at most 1024 bytes",
                    );
                }
            }
            if !(1..=1_000).contains(&g.max_failures) {
                self.err(format!("{q}.max_failures"), "must be between 1 and 1000");
            }
            if !(1..=86_400).contains(&g.window_seconds) {
                self.err(format!("{q}.window_seconds"), "must be between 1 and 86400");
            }
            if !(1..=604_800).contains(&g.ban_seconds) {
                self.err(format!("{q}.ban_seconds"), "must be between 1 and 604800");
            }
        }
        if let Some(c) = &m.countries {
            self.countries(&format!("{p}.countries"), c);
        }
        if let Some(c) = &m.asn {
            self.asn(&format!("{p}.asn"), c);
        }
        if let Some(b) = &m.browser_cache {
            self.browser_cache(&format!("{p}.browser_cache"), b);
        }
        if let Some(s) = &m.security_headers {
            self.security_headers(&format!("{p}.security_headers"), s);
        }
        for (what, list) in [
            ("ip_allowlist", &m.ip_allowlist),
            ("ip_denylist", &m.ip_denylist),
        ] {
            if list.len() > MAX_IP_ALLOWLIST {
                self.err(
                    format!("{p}.{what}"),
                    format!("more than {MAX_IP_ALLOWLIST} entries"),
                );
            }
            for (i, e) in list.iter().enumerate() {
                if let Err(why) = parse_cidr(e) {
                    self.err(format!("{p}.{what}[{i}]"), why);
                }
            }
        }
        self.client_certificate(&p, m);
        self.cors(&p, m);
        if let Some(rl) = &m.rate_limit {
            self.rate_limit(&format!("{p}.rate_limit"), rl);
        }
        if let Some(r) = &m.redirect {
            if let Err(why) = check_redirect_origin(&r.to) {
                self.err(format!("{p}.redirect.to"), why);
            }
            if let Some(path) = &r.path {
                self.rewrite(&format!("{p}.redirect.path"), path);
            }
            match r.status {
                None | Some(301 | 308) => {}
                Some(302 | 307) if r.permanent => self.err(
                    format!("{p}.redirect.status"),
                    "302 and 307 are temporary but permanent is true".to_owned(),
                ),
                Some(302 | 307) => {}
                Some(s) => self.err(
                    format!("{p}.redirect.status"),
                    format!("{s} is not a redirect status; use 301, 302, 307 or 308"),
                ),
            }
        }
        if m.basic_auth.len() > MAX_BASIC_AUTH_USERS {
            self.err(
                format!("{p}.basic_auth"),
                format!("more than {MAX_BASIC_AUTH_USERS} users"),
            );
        }
        let mut users = BTreeSet::new();
        for (i, u) in m.basic_auth.iter().enumerate() {
            let name_ok = !u.username.is_empty()
                && u.username.len() <= 64
                && u.username
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b':');
            if !name_ok {
                self.err(
                    format!("{p}.basic_auth[{i}].username"),
                    "must be 1-64 printable characters without ':'",
                );
            }
            if !users.insert(u.username.as_str()) {
                self.err(format!("{p}.basic_auth[{i}].username"), "listed twice");
            }
            // Cost 4..=14: a higher cost would hold a verification slot
            // for seconds per request.
            let cost_ok = u
                .hash
                .get(4..6)
                .and_then(|c| c.parse::<u8>().ok())
                .is_some_and(|c| (4..=14).contains(&c))
                && u.hash.as_bytes().get(6) == Some(&b'$');
            let hash_ok = u.hash.len() == 60
                && cost_ok
                && ["$2a$", "$2b$", "$2y$"]
                    .iter()
                    .any(|v| u.hash.starts_with(v))
                && u.hash
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'$' | b'.' | b'/'));
            if !hash_ok {
                self.err(format!("{p}.basic_auth[{i}].hash"), "must be a bcrypt hash");
            }
        }
        for (field, map) in [
            ("request_headers", &m.request_headers),
            ("response_headers", &m.response_headers),
        ] {
            if map.len() > MAX_SET_HEADERS {
                self.err(
                    format!("{p}.{field}"),
                    format!("more than {MAX_SET_HEADERS} headers"),
                );
            }
            let mut seen = BTreeSet::new();
            for (key, value) in map {
                let name = ruled_header(key);
                let lower = name.to_ascii_lowercase();
                let is_host = key.eq_ignore_ascii_case("host") && field == "request_headers";
                if is_host && let Err(why) = check_origin(&format!("http://{value}")) {
                    self.err(
                        format!("{p}.{field}.{key}"),
                        format!("as `host` or `host:port`: {why}"),
                    );
                }
                if key.starts_with('+') && value.is_empty() {
                    self.err(format!("{p}.{field}.{key}"), "nothing to add");
                }
                let token = !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
                if !token {
                    self.err(format!("{p}.{field}.{key}"), "must be an HTTP header name");
                } else if !may_set_header(&lower, field == "request_headers") && !is_host {
                    self.err(
                        format!("{p}.{field}.{key}"),
                        "cannot be set by a middleware",
                    );
                }
                if !seen.insert(key.to_ascii_lowercase()) {
                    self.err(
                        format!("{p}.{field}.{key}"),
                        "listed twice (names ignore case)",
                    );
                }
                if value.len() > MAX_SET_HEADER_VALUE_LEN
                    || !value
                        .bytes()
                        .all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic())
                {
                    self.err(
                        format!("{p}.{field}.{key}"),
                        format!("value must be at most {MAX_SET_HEADER_VALUE_LEN} printable ASCII characters"),
                    );
                }
            }
        }
    }

    fn browser_cache(&mut self, p: &str, b: &BrowserCache) {
        let year = BROWSER_CACHE_VERSIONED_TTL;
        if b.ttl_seconds.is_some_and(|t| t > year) {
            self.err(format!("{p}.ttl_seconds"), "must be between 0 and 31536000");
        }
        if b.versioned_ttl_seconds.is_some_and(|t| t == 0 || t > year) {
            self.err(
                format!("{p}.versioned_ttl_seconds"),
                "must be between 1 and 31536000",
            );
        }
        for (c, t) in &b.class_ttl_seconds {
            if *t > year {
                self.err(
                    format!("{p}.class_ttl_seconds.{}", c.name()),
                    "must be between 0 and 31536000",
                );
            }
        }
        let mut seen = BTreeSet::new();
        for (i, c) in b.classes.iter().enumerate() {
            if !seen.insert(*c) {
                self.err(format!("{p}.classes[{i}]"), "listed twice");
            }
        }
        for (what, list) in [("paths", &b.paths), ("exclude_paths", &b.exclude_paths)] {
            if list.len() > 64 {
                self.err(format!("{p}.{what}"), "at most 64 entries");
            }
            for (j, x) in list.iter().enumerate() {
                if let Err(why) = check_path_prefix(x) {
                    self.err(format!("{p}.{what}[{j}]"), why);
                }
            }
        }
        for (what, list) in [
            ("version_query", &b.version_query),
            ("bypass_query", &b.bypass_query),
            ("private_cookies", &b.private_cookies),
        ] {
            if list.len() > 64 {
                self.err(format!("{p}.{what}"), "at most 64 entries");
            }
            for (j, n) in list.iter().enumerate() {
                if n.is_empty()
                    || n.len() > 128
                    || !n
                        .bytes()
                        .all(|c| c.is_ascii_graphic() && !b";=,&".contains(&c))
                {
                    self.err(
                        format!("{p}.{what}[{j}]"),
                        "must be 1 to 128 visible characters without ';', '=', ',' or '&'",
                    );
                }
            }
        }
    }

    fn error_pages(&mut self, p: &str, e: &ErrorPages) {
        use bounds::*;
        if e.pages.is_empty() && e.dir.is_none() && !e.intercept_upstream {
            self.err(p, "needs pages, a dir or intercept_upstream");
        }
        if e.intercept_upstream && e.status.is_empty() {
            self.err(
                format!("{p}.status"),
                "intercept_upstream needs the status codes to replace",
            );
        }
        if e.status.len() > MAX_ERROR_STATUS_ENTRIES {
            self.err(
                format!("{p}.status"),
                format!("at most {MAX_ERROR_STATUS_ENTRIES} entries"),
            );
        }
        for (i, s) in e.status.iter().enumerate() {
            if error_status_range(s).is_none() {
                self.err(
                    format!("{p}.status[{i}]"),
                    "must be a code (\"404\") or a range (\"500-599\") within 400-599",
                );
            }
        }
        let mut total = 0usize;
        for (key, page) in &e.pages {
            if error_page_key(key).is_none() {
                self.err(
                    format!("{p}.pages.{key}"),
                    "key must be a code within 400-599 (\"404\") or a class (\"4xx\", \"5xx\")",
                );
            }
            if page.is_empty() {
                self.err(format!("{p}.pages.{key}"), "must not be empty");
            }
            if page.len() > MAX_ERROR_PAGE_BYTES {
                self.err(
                    format!("{p}.pages.{key}"),
                    format!(
                        "{} bytes exceed the limit of {MAX_ERROR_PAGE_BYTES}",
                        page.len()
                    ),
                );
            }
            if page.contains('\0') {
                self.err(format!("{p}.pages.{key}"), "must not contain NUL");
            }
            total += page.len();
        }
        if total > MAX_ERROR_PAGES_PER_ROUTE_BYTES {
            self.err(
                format!("{p}.pages"),
                format!(
                    "{total} bytes exceed the limit of {MAX_ERROR_PAGES_PER_ROUTE_BYTES} per route"
                ),
            );
        }
        if let Some(dir) = &e.dir {
            self.file_path(&format!("{p}.dir"), dir);
            if dir.components().any(|c| {
                !matches!(
                    c,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }) {
                self.err(format!("{p}.dir"), "must not contain '.' or '..'");
            }
        }
    }

    /// Method names are HTTP tokens (RFC 9110); upper case after
    /// normalizing, so `get` and `GET` are one method.
    fn method_matches(&mut self, p: &str, methods: &[String]) {
        use bounds::*;
        if methods.len() > MAX_METHOD_MATCHES {
            self.err(
                format!("{p}.methods"),
                format!("more than {MAX_METHOD_MATCHES} methods"),
            );
        }
        for (i, m) in methods.iter().enumerate() {
            let is_token = !m.is_empty()
                && m.len() <= 32
                && m.bytes()
                    .all(|b| b.is_ascii_uppercase() || b"-_".contains(&b));
            if !is_token {
                self.err(
                    format!("{p}.methods[{i}]"),
                    "must be an HTTP method name (letters, '-' or '_')",
                );
            }
        }
    }

    /// Counts the table of a route's expression, or says what is wrong.
    /// After a few that are refused, or once they need too much together,
    /// the rest is not looked at: the document is refused already, and
    /// finding out that one is too large takes milliseconds.
    fn expression(
        &mut self,
        at: &str,
        x: &str,
        size: impl FnOnce(&str) -> Result<path_regex::Size, String>,
    ) {
        if self.refused_expressions >= 8
            || self.path_tables > path_regex::MAX_TABLES
            || self.path_steps > path_regex::MAX_STEPS
        {
            return;
        }
        match size(x) {
            Err(why) => {
                self.refused_expressions += 1;
                self.err(at, why);
            }
            Ok(size) => {
                self.path_tables = self.path_tables.saturating_add(size.memory);
                if self.path_tables > path_regex::MAX_TABLES {
                    self.err(
                        at,
                        "the expressions of all routes together need more than 32 MiB",
                    );
                }
                if self.seen_expressions.insert(x.to_owned()) {
                    self.path_steps = self.path_steps.saturating_add(size.steps);
                    if self.path_steps > path_regex::MAX_STEPS {
                        self.err(
                            at,
                            "the expressions of all routes together take too long to prepare: use fewer, or smaller repetitions such as {1,100}",
                        );
                    }
                }
            }
        }
    }

    fn rewrite(&mut self, at: &str, rewrite: &PathRewrite) {
        if let Err((field, why)) = rewrite.check() {
            self.err(format!("{at}.{field}"), why);
        }
        if let PathRewrite::ReplaceRegex { regex, with } = rewrite {
            let mut wrong_with = None;
            self.expression(&format!("{at}.regex"), regex, |x| {
                match path_replace::Replacement::check(x, with) {
                    Ok(size) => Ok(size),
                    Err(("with", why)) => {
                        wrong_with = Some(why);
                        Ok(path_regex::Size {
                            memory: 0,
                            steps: path_regex::LEAST_STEPS,
                        })
                    }
                    Err((_, why)) => Err(why),
                }
            });
            if let Some(why) = wrong_with {
                self.err(format!("{at}.with"), why);
            }
        }
    }

    fn header_matches(&mut self, p: &str, headers: &[HeaderMatch]) {
        use bounds::*;
        if headers.len() > MAX_HEADER_MATCHES {
            self.err(
                format!("{p}.headers"),
                format!("more than {MAX_HEADER_MATCHES} header conditions"),
            );
        }
        let mut names = BTreeSet::new();
        for (i, h) in headers.iter().enumerate() {
            let is_token = !h.name.is_empty()
                && h.name.len() <= 64
                && h.name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
            if !is_token {
                self.err(
                    format!("{p}.headers[{i}].name"),
                    "must be an HTTP header name",
                );
            } else if matches!(
                h.name.as_str(),
                "host" | "connection" | "transfer-encoding" | "content-length" | "te" | "upgrade"
            ) {
                self.err(
                    format!("{p}.headers[{i}].name"),
                    format!(
                        "'{}' cannot be matched; use hosts or the protocol instead",
                        h.name
                    ),
                );
            }
            if !names.insert(h.name.as_str()) {
                self.err(
                    format!("{p}.headers[{i}].name"),
                    format!("header '{}' is listed twice", h.name),
                );
            }
            if let Some(pattern) = &h.regex {
                let at = format!("{p}.headers[{i}].regex");
                if !h.value.is_empty() {
                    self.err(&at, "give either value or regex, not both");
                }
                self.expression(&at, pattern, path_regex::PathRegex::value_size);
            } else if h.value.is_empty()
                || h.value.len() > MAX_HEADER_VALUE_LEN
                || !h.value.bytes().all(|b| (0x20..0x7f).contains(&b))
            {
                self.err(
                    format!("{p}.headers[{i}].value"),
                    format!("must be 1-{MAX_HEADER_VALUE_LEN} printable ASCII characters"),
                );
            }
        }
    }

    fn query_matches(&mut self, p: &str, query: &[QueryMatch]) {
        use bounds::*;
        if query.len() > MAX_QUERY_MATCHES {
            self.err(
                format!("{p}.query"),
                format!("more than {MAX_QUERY_MATCHES} query conditions"),
            );
        }
        let mut names = BTreeSet::new();
        for (i, q) in query.iter().enumerate() {
            if q.name.is_empty()
                || q.name.len() > MAX_QUERY_NAME_LEN
                || q.name.chars().any(char::is_control)
            {
                self.err(
                    format!("{p}.query[{i}].name"),
                    format!("must be 1-{MAX_QUERY_NAME_LEN} bytes without control characters"),
                );
            }
            if !names.insert(q.name.as_str()) {
                self.err(
                    format!("{p}.query[{i}].name"),
                    format!("parameter '{}' is listed twice", q.name),
                );
            }
            if q.value.len() > MAX_HEADER_VALUE_LEN || q.value.chars().any(char::is_control) {
                self.err(
                    format!("{p}.query[{i}].value"),
                    format!(
                        "must be at most {MAX_HEADER_VALUE_LEN} bytes without control characters"
                    ),
                );
            }
        }
    }

    fn upstream(&mut self, p: &str, u: &Upstream, protection: Protection) {
        use bounds::*;
        self.sticky(p, u);
        self.hash_by(p, u);
        self.upstream_tls(p, u);
        if u.targets.is_empty() {
            self.err(format!("{p}.targets"), "must list at least one target");
        }
        if u.targets.len() > MAX_TARGETS_PER_UPSTREAM {
            self.err(
                format!("{p}.targets"),
                format!("more than {MAX_TARGETS_PER_UPSTREAM} targets"),
            );
        }
        let mut seen = BTreeSet::new();
        let mut total: u64 = 0;
        for (i, t) in u.targets.iter().enumerate() {
            if !seen.insert(&t.address) {
                self.err(
                    format!("{p}.targets[{i}].address"),
                    format!("duplicate target {}", t.address),
                );
            }
            if t.address.port() == Some(0) {
                self.err(format!("{p}.targets[{i}].address"), "port must not be 0");
            }
            match &t.address {
                TargetAddress::Ip(a) if a.ip().is_unspecified() || a.ip().is_multicast() => {
                    self.err(
                        format!("{p}.targets[{i}].address"),
                        "must be a unicast address",
                    );
                }
                TargetAddress::Name { host, .. } if !is_dns_name(host) || host.starts_with('*') => {
                    self.err(
                        format!("{p}.targets[{i}].address"),
                        format!("'{host}' is not a valid host name"),
                    );
                }
                #[cfg(not(unix))]
                TargetAddress::Unix(_) => {
                    self.err(
                        format!("{p}.targets[{i}].address"),
                        "unix socket targets are not supported on this platform",
                    );
                }
                _ => {}
            }
            if t.weight == 0 || t.weight > MAX_WEIGHT {
                self.err(
                    format!("{p}.targets[{i}].weight"),
                    format!("must be between 1 and {MAX_WEIGHT}"),
                );
            }
            total += u64::from(t.weight);
        }
        if total > u64::from(MAX_TOTAL_WEIGHT) {
            self.err(
                format!("{p}.targets"),
                format!("total weight exceeds {MAX_TOTAL_WEIGHT}"),
            );
        }
        if let Some(ph) = &u.passive_health {
            if !(1..=100).contains(&ph.max_failures) {
                self.err(
                    format!("{p}.passive_health.max_failures"),
                    "must be between 1 and 100",
                );
            }
            if !(1..=3600).contains(&ph.ejection_seconds) {
                self.err(
                    format!("{p}.passive_health.ejection_seconds"),
                    "must be between 1 and 3600",
                );
            }
        }
        if let Some(h) = &u.health_check {
            if h.port.is_some()
                && u.targets
                    .iter()
                    .any(|t| matches!(t.address, TargetAddress::Unix(_)))
            {
                self.err(
                    format!("{p}.health_check.port"),
                    "a unix socket target has no port to replace; remove `port`",
                );
            }
            if let Err(why) = check_path_prefix(&h.path) {
                self.err(format!("{p}.health_check.path"), why);
            }
            self.expect_body(p, h.expect_body.as_deref());
            if let Some(host) = &h.host
                && check_host_pattern(host).is_err()
            {
                self.err(
                    format!("{p}.health_check.host"),
                    "must be a valid host name",
                );
            }
            if !(100..=3_600_000).contains(&h.interval_ms) {
                self.err(
                    format!("{p}.health_check.interval_ms"),
                    "must be between 100 and 3600000",
                );
            }
            if h.timeout_ms < 50 || h.timeout_ms > h.interval_ms {
                self.err(
                    format!("{p}.health_check.timeout_ms"),
                    "must be at least 50 and not longer than the interval",
                );
            }
            for (field, value) in [
                ("healthy_threshold", h.healthy_threshold),
                ("unhealthy_threshold", h.unhealthy_threshold),
            ] {
                if !(1..=100).contains(&value) {
                    self.err(
                        format!("{p}.health_check.{field}"),
                        "must be between 1 and 100",
                    );
                }
            }
        }
        for (field, value) in [
            ("connect_ms", u.timeouts.connect_ms),
            ("response_header_ms", u.timeouts.response_header_ms),
        ] {
            if !(10..=3_600_000).contains(&value) {
                self.err(
                    format!("{p}.timeouts.{field}"),
                    "must be between 10 and 3600000",
                );
            }
        }
        if let Some(l) = &u.limits {
            self.concurrency(
                &format!("{p}.limits"),
                "max_connections",
                l.max_connections,
                l.max_queue,
                l.queue_timeout_ms,
                l.protection.unwrap_or(protection).upstream().is_some(),
            );
        }
        let total = u.timeouts.total_ms;
        if total != 0 && !(10..=86_400_000).contains(&total) {
            self.err(
                format!("{p}.timeouts.total_ms"),
                "must be 0 (off) or between 10 and 86400000",
            );
        }
        let body_idle = u.timeouts.response_body_idle_ms;
        if body_idle != 0 && !(10..=86_400_000).contains(&body_idle) {
            self.err(
                format!("{p}.timeouts.response_body_idle_ms"),
                "must be 0 (off) or between 10 and 86400000",
            );
        }
    }
}

/// Whether `url` names user information (`user:password@`) in its
/// authority, the part between `scheme://` and the first `/`, `?` or `#`.
pub fn url_has_userinfo(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .is_some_and(|authority| authority.contains('@'))
}

/// `url` without the user information of its authority, for status, logs
/// and diagnostics: `https://user:pw@ca.test/dir` is shown as
/// `https://ca.test/dir`.
pub fn url_without_userinfo(url: &str) -> std::borrow::Cow<'_, str> {
    if !url_has_userinfo(url) {
        return std::borrow::Cow::Borrowed(url);
    }
    let (scheme, rest) = url.split_once("://").map_or(("", url), |(s, r)| (s, r));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let sep = if scheme.is_empty() { "" } else { "://" };
    std::borrow::Cow::Owned(format!("{scheme}{sep}{host}{tail}"))
}

/// `address` for a message that says what is wrong with it. Unlike
/// [`url_without_userinfo`] it takes any text for one: all that stands
/// before the last `@` is left out, whatever a password consists of, and so
/// is what follows a `?` or a `#`, which can be a token.
pub fn without_credentials(address: &str) -> std::borrow::Cow<'_, str> {
    let (before, rest) = match address.rsplit_once('@') {
        Some((before, rest)) => (Some(before), rest),
        None => (None, address),
    };
    // The `@` may be one in a query, whose next value follows an `&`: then
    // no more is shown than a host.
    let in_query = before.is_some_and(|b| b.contains(['?', '#']));
    let of_a_host = |c: char| c.is_ascii_alphanumeric() || ".:-[]".contains(c);
    let end = rest.find(|c| matches!(c, '?' | '#') || in_query && !of_a_host(c));
    let (rest, more) = match end.and_then(|at| Some((at, rest[at..].chars().next()?))) {
        Some((at, c)) => (&rest[..at + c.len_utf8()], "…"),
        None => (rest, ""),
    };
    if before.is_none() {
        return match more {
            "" => address.into(),
            more => format!("{rest}{more}").into(),
        };
    }
    let scheme = (["https://", "http://"].iter())
        .find(|scheme| address.starts_with(**scheme))
        .unwrap_or(&"");
    format!("{scheme}***@{rest}{more}").into()
}

/// `text` without the user names and passwords of the addresses in it, for
/// what shows a configuration or a part of one: `proxy_pass http://me:pw@app;`
/// is shown as `proxy_pass http://***@app;`. An @ elsewhere, as in an email
/// address or a path, stays.
pub fn hide_passwords(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains('@') {
        return text.into();
    }
    let mut shown = String::with_capacity(text.len());
    let ends = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`');
    for word in text.split_inclusive(ends) {
        let mut rest = word;
        while let Some((scheme, after)) = rest.split_once("://") {
            shown.extend([scheme, "://"]);
            let host = &after[..after.find(['/', '?', '#']).unwrap_or(after.len())];
            // A password can hold a `/` as well. What follows the colon of a
            // host is a number.
            let port = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
            let whole = host.starts_with('[') || host.rsplit_once(':').is_none_or(|(_, p)| port(p));
            let end = match whole {
                true => host.len(),
                false => after.find("://").unwrap_or(after.len()),
            };
            rest = match after[..end].rfind('@') {
                Some(at) => {
                    shown.push_str("***");
                    &after[at..]
                }
                None => after,
            };
        }
        // Without a scheme, `name:password@` is what gives it away.
        let bare = (rest.len() == word.len())
            .then(|| rest.rfind('@'))
            .flatten();
        let named = |at: usize| {
            (rest[..at].split_once(':'))
                .is_some_and(|(name, _)| !name.contains('/') && !matches!(name, "mailto" | "unix"))
        };
        if let Some(at) = bare.filter(|at| named(*at)) {
            shown.push_str("***");
            rest = &rest[at..];
        }
        shown.push_str(rest);
    }
    shown.into()
}

/// Identifier syntax shared by every named object.
pub fn is_valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= bounds::MAX_ID_LEN
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// Checks a normalized (lower-case, no trailing dot) host pattern: a DNS
/// name, an IP literal, or `*.` followed by a DNS name with at least two
/// labels.
pub fn check_host_pattern(h: &str) -> Result<(), String> {
    if h.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if let Some(ip) = ipv6_host(h) {
        let usual = format!("[{ip}]");
        return if h == usual {
            Ok(())
        } else {
            Err(format!("'{h}' is written '{usual}'"))
        };
    }
    let (name, wildcard) = match h.strip_prefix("*.") {
        Some(rest) => (rest, true),
        None => (h, false),
    };
    if wildcard && !name.contains('.') {
        return Err(format!(
            "wildcard '{h}' must cover a name with at least two labels"
        ));
    }
    if is_dns_name(name) {
        Ok(())
    } else {
        Err(format!("'{h}' is not a valid lower-case host name"))
    }
}

/// The address of the host `[::1]`.
fn ipv6_host(host: &str) -> Option<std::net::Ipv6Addr> {
    host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// `1.0.0.127.in-addr.arpa` for the host `127.0.0.1`, the same in `ip6.arpa`
/// for `[::1]`. Nothing for a name.
pub fn reverse_name(host: &str) -> Option<String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        for b in ip.octets().iter().rev() {
            let _ = write!(out, "{b}.");
        }
        return Some(out + "in-addr.arpa");
    }
    for b in ipv6_host(host)?.octets().iter().rev() {
        let _ = write!(out, "{:x}.{:x}.", b & 15, b >> 4);
    }
    Some(out + "ip6.arpa")
}

/// A lower-case DNS name: labels of 1-63 characters of a-z, 0-9 and '-'
/// (not at either end), total length up to 253.
pub fn is_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
    })
}

/// An origin for redirects: `http(s)://host[:port]` with a DNS name or an
/// IP literal, nothing after it.
pub fn check_origin(to: &str) -> Result<(), String> {
    let rest = to
        .strip_prefix("https://")
        .or_else(|| to.strip_prefix("http://"))
        .ok_or("must start with http:// or https://")?;
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or("unterminated IPv6 literal")?;
        h.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 literal")?;
        (
            None,
            after
                .strip_prefix(':')
                .map(Some)
                .unwrap_or_else(|| (!after.is_empty()).then_some("x")),
        )
    } else {
        match rest.split_once(':') {
            Some((h, p)) => (Some(h), Some(p)),
            None => (Some(rest), None),
        }
    };
    if let Some(h) = host
        && h.parse::<std::net::Ipv4Addr>().is_err()
        && !(is_dns_name(h) && !h.contains('_'))
    {
        return Err(
            "must be an origin such as https://example.com (lower-case host, no path)".into(),
        );
    }
    if let Some(p) = port
        && !p.parse::<u16>().is_ok_and(|n| n != 0 && n.to_string() == p)
    {
        return Err("port must be 1 to 65535".into());
    }
    Ok(())
}

/// An origin as [`check_origin`] takes it, or one with [`REQUESTED_HOST`].
pub fn check_redirect_origin(to: &str) -> Result<(), String> {
    let after = to
        .split_once("://")
        .and_then(|(scheme, rest)| Some((scheme, rest.strip_prefix(REQUESTED_HOST)?)));
    match after {
        Some((scheme, port)) if port.is_empty() || port.starts_with(':') => {
            check_origin(&format!("{scheme}://host{port}"))
        }
        _ => check_origin(to),
    }
}

/// A path prefix: starts with '/', printable ASCII without query, fragment,
/// percent escapes, backslashes or dot segments.
pub fn check_path_prefix(p: &str) -> Result<(), String> {
    if !p.starts_with('/') {
        return Err("must start with '/'".into());
    }
    if p.len() > bounds::MAX_PATH_PREFIX_LEN {
        return Err(format!(
            "longer than {} characters",
            bounds::MAX_PATH_PREFIX_LEN
        ));
    }
    if p.bytes()
        .any(|c| !c.is_ascii_graphic() || matches!(c, b'?' | b'#' | b'%' | b'\\'))
    {
        return Err("must be printable ASCII without '?', '#', '%' or '\\'".into());
    }
    if p.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("must not contain '.' or '..' segments".into());
    }
    // Requests are matched with slashes merged and `;parameters` dropped:
    // a prefix written with either would never match.
    if p.contains("//") || p.contains(';') {
        return Err("must not contain '//' or ';'".into());
    }
    if p.len() > 1 && p.ends_with('/') {
        return Err("must not end with '/' (prefixes match on segment boundaries)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod protection_tests {
    use super::*;

    fn route(l: serde_json::Value) -> RouteLimits {
        serde_json::from_value(l).expect("route limits")
    }

    #[test]
    fn explicit_fields_beat_the_route_profile_which_beats_the_global_one() {
        let std = Protection::Standard;
        // Nothing anywhere: off.
        assert_eq!(RouteLimits::resolve(None, Protection::Off), None);
        // The global profile fills a route without limits.
        assert_eq!(RouteLimits::resolve(None, std), std.route());
        // An explicit field wins; the rest come from the profile.
        let r = RouteLimits::resolve(Some(&route(serde_json::json!({"max_in_flight": 10}))), std)
            .expect("on");
        assert_eq!((r.max, r.max_queue), (10, 256));
        // Explicit 0 turns the limit off under any profile.
        assert_eq!(
            RouteLimits::resolve(Some(&route(serde_json::json!({"max_in_flight": 0}))), std),
            None
        );
        // The route's profile beats the global one, both ways.
        assert_eq!(
            RouteLimits::resolve(Some(&route(serde_json::json!({"protection": "off"}))), std),
            None
        );
        assert_eq!(
            RouteLimits::resolve(
                Some(&route(serde_json::json!({"protection": "standard"}))),
                Protection::Off
            ),
            std.route()
        );
        // Upstreams resolve the same way.
        let u: UpstreamLimits =
            serde_json::from_value(serde_json::json!({"max_queue": 3})).expect("upstream");
        let c = UpstreamLimits::resolve(Some(&u), std).expect("on");
        assert_eq!((c.max, c.max_queue), (1_024, 3));
        assert_eq!(UpstreamLimits::resolve(Some(&u), Protection::Off), None);
    }

    #[test]
    fn global_values_follow_the_profile_unless_set() {
        let mut l = Limits {
            protection: Protection::Standard,
            ..Limits::default()
        };
        assert_eq!(l.effective_max_connections(), 50_000);
        assert_eq!(l.tenant_max_in_flight("t"), 4_096);
        assert_eq!(l.effective_max_requests_per_client(), 256);
        l.max_requests_per_client = Some(0);
        assert_eq!(l.effective_max_requests_per_client(), 0, "explicit 0 wins");
        l.max_requests_per_client = None;
        assert_eq!(Limits::default().effective_max_requests_per_client(), 0);
        assert_eq!(l.effective_memory_shedding(), None);
        l.max_connections = Some(0);
        l.max_in_flight_per_tenant = Some(7);
        l.tenant_in_flight.insert("vip".into(), 0);
        assert_eq!(l.effective_max_connections(), 0);
        assert_eq!(l.tenant_max_in_flight("t"), 7);
        assert_eq!(l.tenant_max_in_flight("vip"), 0);
        l.protection = Protection::Adaptive;
        assert_eq!(
            l.effective_memory_shedding(),
            Some(MemoryShedding::default())
        );
        l.memory_shedding = Some(MemoryShedding {
            enabled: false,
            ..MemoryShedding::default()
        });
        assert_eq!(l.effective_memory_shedding(), None, "explicit off wins");
    }

    #[test]
    fn a_queue_may_lean_on_the_profiles_limit() {
        let doc = |limits: serde_json::Value, route: serde_json::Value| {
            let c: GatewayConfig = serde_json::from_value(serde_json::json!({
                "version": 1,
                "limits": limits,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:1"}]}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                            "limits": route, "action": {"type": "forward", "upstream": "u"}}]
            }))
            .expect("schema");
            c.validate().map_err(|e| e.to_string())
        };
        let q = serde_json::json!({"max_queue": 5});
        assert!(doc(serde_json::json!({}), q.clone()).is_err());
        assert!(doc(serde_json::json!({"protection": "standard"}), q.clone()).is_ok());
        assert!(
            doc(
                serde_json::json!({}),
                serde_json::json!({"protection": "adaptive", "max_queue": 5})
            )
            .is_ok()
        );
        let e = doc(
            serde_json::json!({"protection": "standard"}),
            serde_json::json!({"max_in_flight": 0, "max_queue": 5}),
        )
        .expect_err("explicit 0 has no queue");
        assert!(
            e.contains("routes[0].limits.max_queue") || e.contains("max_queue"),
            "{e}"
        );
        assert!(
            serde_json::from_value::<Limits>(serde_json::json!({"protection": "max"})).is_err()
        );
    }
}
