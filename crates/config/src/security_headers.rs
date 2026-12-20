//! Security response headers: a route's `middlewares.security_headers`
//! and the document's default `security_headers` (off when absent).
//!
//! The profiles are deliberately mild, so that turning one on cannot break
//! an application: no profile but `custom` sends `Content-Security-Policy`,
//! `Cross-Origin-Opener-Policy` or `Cross-Origin-Resource-Policy`, because
//! each of those can stop a working page (inline scripts, popups used for
//! sign-in, assets embedded by other sites). The gateway never replaces a
//! header the response already has, so an application's own policy wins.

use crate::{GatewayConfig, Middlewares};
use serde::{Deserialize, Serialize};

/// One year: what `standard` sends and what the HSTS preload list asks
/// for at least.
pub const HSTS_ONE_YEAR: u32 = 31_536_000;
/// Two years: what `strict` sends (the preload list's recommendation).
pub const HSTS_TWO_YEARS: u32 = 63_072_000;
/// Longest `Content-Security-Policy` accepted (policies list origins).
pub const MAX_CSP_LEN: usize = 4_096;
/// Longest value of the other text fields.
pub const MAX_VALUE_LEN: usize = 1_024;

/// `Permissions-Policy` of `strict`: only the Topics API is turned off.
/// It hands ad scripts interest categories computed from the visitor's
/// browsing history; no page feature depends on it (ads are still served,
/// only without those categories), so it cannot break a site, unlike
/// camera, microphone, geolocation, payment or fullscreen, which real
/// sites use and which `strict` therefore leaves alone.
pub const STRICT_PERMISSIONS_POLICY: &str = "browsing-topics=()";

/// Which headers a response gets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    /// None (a route uses this to opt out of the document's default).
    #[default]
    Disabled,
    /// `X-Content-Type-Options: nosniff`, `Referrer-Policy:
    /// strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN`,
    /// and on HTTPS `Strict-Transport-Security: max-age=31536000`.
    Standard,
    /// `standard` with `Strict-Transport-Security: max-age=63072000;
    /// includeSubDomains` and `Permissions-Policy: browsing-topics=()`.
    Strict,
    /// `standard`, changed by the fields set next to the profile; the only
    /// profile that can send CSP, COOP and CORP.
    Custom,
}

/// `X-Frame-Options`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FrameOptions {
    Deny,
    Sameorigin,
    /// Not sent.
    Off,
}

/// `Cross-Origin-Opener-Policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OpenerPolicy {
    SameOrigin,
    SameOriginAllowPopups,
    UnsafeNone,
}

/// `Cross-Origin-Resource-Policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ResourcePolicy {
    SameOrigin,
    SameSite,
    CrossOrigin,
}

/// Security headers added to responses that do not carry them already.
/// The fields after `profile` are for `custom` only (each changes the
/// `standard` value it names; an empty text removes that header).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SecurityHeaders {
    pub profile: SecurityProfile,
    /// HSTS `max-age` (HTTPS responses only); 0 sends no HSTS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts_max_age_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts_include_subdomains: Option<bool>,
    /// Asks to be put on the browsers' preload list: hard to undo, so it
    /// needs `hsts_include_subdomains` and a `max-age` of a year or more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts_preload: Option<bool>,
    /// `X-Content-Type-Options: nosniff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type_options: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_options: Option<FrameOptions>,
    /// One or more comma-separated referrer policy tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referrer_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_security_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_origin_opener_policy: Option<OpenerPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_origin_resource_policy: Option<ResourcePolicy>,
}

/// The headers a [`SecurityHeaders`] adds: names in lower case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSecurityHeaders {
    /// `Strict-Transport-Security`, for HTTPS responses only.
    pub hsts: Option<String>,
    /// Headers for every response.
    pub always: Vec<(&'static str, String)>,
}

impl ResolvedSecurityHeaders {
    pub fn is_empty(&self) -> bool {
        self.hsts.is_none() && self.always.is_empty()
    }
}

impl SecurityHeaders {
    /// Whether a field other than `profile` is set.
    fn has_custom_fields(&self) -> bool {
        let SecurityHeaders {
            profile: _,
            hsts_max_age_seconds,
            hsts_include_subdomains,
            hsts_preload,
            content_type_options,
            frame_options,
            referrer_policy,
            permissions_policy,
            content_security_policy,
            cross_origin_opener_policy,
            cross_origin_resource_policy,
        } = self;
        hsts_max_age_seconds.is_some()
            || hsts_include_subdomains.is_some()
            || hsts_preload.is_some()
            || content_type_options.is_some()
            || frame_options.is_some()
            || referrer_policy.is_some()
            || permissions_policy.is_some()
            || content_security_policy.is_some()
            || cross_origin_opener_policy.is_some()
            || cross_origin_resource_policy.is_some()
    }

    /// The headers this setting adds (empty for `disabled`).
    pub fn resolve(&self) -> ResolvedSecurityHeaders {
        let strict = self.profile == SecurityProfile::Strict;
        let custom = self.profile == SecurityProfile::Custom;
        if self.profile == SecurityProfile::Disabled {
            return ResolvedSecurityHeaders::default();
        }
        let pick = |v: Option<&str>, d: &str| -> Option<String> {
            let v = if custom { v.unwrap_or(d) } else { d };
            (!v.is_empty()).then(|| v.to_owned())
        };
        let max_age = if custom {
            self.hsts_max_age_seconds.unwrap_or(HSTS_ONE_YEAR)
        } else if strict {
            HSTS_TWO_YEARS
        } else {
            HSTS_ONE_YEAR
        };
        let sub = strict || (custom && self.hsts_include_subdomains == Some(true));
        let preload = custom && self.hsts_preload == Some(true);
        let hsts = (max_age > 0).then(|| {
            let mut v = format!("max-age={max_age}");
            if sub {
                v.push_str("; includeSubDomains");
            }
            if preload {
                v.push_str("; preload");
            }
            v
        });
        let mut always = Vec::new();
        if !custom || self.content_type_options != Some(false) {
            always.push(("x-content-type-options", "nosniff".to_owned()));
        }
        let frame = if custom {
            self.frame_options.unwrap_or(FrameOptions::Sameorigin)
        } else {
            FrameOptions::Sameorigin
        };
        match frame {
            FrameOptions::Deny => always.push(("x-frame-options", "DENY".to_owned())),
            FrameOptions::Sameorigin => always.push(("x-frame-options", "SAMEORIGIN".to_owned())),
            FrameOptions::Off => {}
        }
        if let Some(v) = pick(
            self.referrer_policy.as_deref(),
            "strict-origin-when-cross-origin",
        ) {
            always.push(("referrer-policy", v));
        }
        let permissions = if strict {
            STRICT_PERMISSIONS_POLICY
        } else {
            ""
        };
        if let Some(v) = pick(self.permissions_policy.as_deref(), permissions) {
            always.push(("permissions-policy", v));
        }
        if custom {
            if let Some(v) = pick(self.content_security_policy.as_deref(), "") {
                always.push(("content-security-policy", v));
            }
            if let Some(p) = self.cross_origin_opener_policy {
                let v = match p {
                    OpenerPolicy::SameOrigin => "same-origin",
                    OpenerPolicy::SameOriginAllowPopups => "same-origin-allow-popups",
                    OpenerPolicy::UnsafeNone => "unsafe-none",
                };
                always.push(("cross-origin-opener-policy", v.to_owned()));
            }
            if let Some(p) = self.cross_origin_resource_policy {
                let v = match p {
                    ResourcePolicy::SameOrigin => "same-origin",
                    ResourcePolicy::SameSite => "same-site",
                    ResourcePolicy::CrossOrigin => "cross-origin",
                };
                always.push(("cross-origin-resource-policy", v.to_owned()));
            }
        }
        ResolvedSecurityHeaders { hsts, always }
    }
}

impl GatewayConfig {
    /// The security headers a route with these middlewares gets: its own
    /// setting, else the document's default; `None` when that is off.
    pub fn route_security_headers(&self, m: &Middlewares) -> Option<ResolvedSecurityHeaders> {
        m.security_headers
            .as_ref()
            .or(self.security_headers.as_ref())
            .map(SecurityHeaders::resolve)
            .filter(|r| !r.is_empty())
    }
}

const REFERRER_TOKENS: [&str; 8] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

fn printable(v: &str) -> bool {
    v.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

impl crate::Validator {
    pub(crate) fn security_headers(&mut self, p: &str, s: &SecurityHeaders) {
        if s.profile != SecurityProfile::Custom {
            if s.has_custom_fields() {
                self.err(
                    p,
                    "fields other than profile need profile 'custom' (standard and strict are fixed sets)",
                );
            }
            return;
        }
        let max_age = s.hsts_max_age_seconds.unwrap_or(HSTS_ONE_YEAR);
        if max_age > HSTS_TWO_YEARS {
            self.err(
                format!("{p}.hsts_max_age_seconds"),
                format!("must be between 0 and {HSTS_TWO_YEARS} (two years)"),
            );
        }
        if s.hsts_preload == Some(true)
            && (s.hsts_include_subdomains != Some(true) || max_age < HSTS_ONE_YEAR)
        {
            self.err(
                format!("{p}.hsts_preload"),
                format!(
                    "needs hsts_include_subdomains: true and hsts_max_age_seconds of at least {HSTS_ONE_YEAR}"
                ),
            );
        }
        if max_age == 0 && (s.hsts_include_subdomains == Some(true) || s.hsts_preload == Some(true))
        {
            self.err(
                format!("{p}.hsts_max_age_seconds"),
                "is 0 (no HSTS) while other hsts fields are set",
            );
        }
        if let Some(r) = &s.referrer_policy
            && !r.is_empty()
            && !r.split(',').all(|t| REFERRER_TOKENS.contains(&t.trim()))
        {
            self.err(
                format!("{p}.referrer_policy"),
                format!(
                    "must be empty or comma-separated tokens of: {}",
                    REFERRER_TOKENS.join(", ")
                ),
            );
        }
        for (field, value, max) in [
            ("permissions_policy", &s.permissions_policy, MAX_VALUE_LEN),
            (
                "content_security_policy",
                &s.content_security_policy,
                MAX_CSP_LEN,
            ),
        ] {
            if let Some(v) = value
                && (v.len() > max || !printable(v))
            {
                self.err(
                    format!("{p}.{field}"),
                    format!("must be at most {max} printable ASCII characters"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(v: serde_json::Value) -> SecurityHeaders {
        serde_json::from_value(v).expect("parses")
    }

    fn names(r: &ResolvedSecurityHeaders) -> Vec<(&str, &str)> {
        r.always.iter().map(|(n, v)| (*n, v.as_str())).collect()
    }

    #[test]
    fn profiles_resolve_to_their_documented_sets() {
        let d = sh(serde_json::json!({"profile": "disabled"})).resolve();
        assert!(d.is_empty());
        let s = sh(serde_json::json!({"profile": "standard"})).resolve();
        assert_eq!(s.hsts.as_deref(), Some("max-age=31536000"));
        assert_eq!(
            names(&s),
            [
                ("x-content-type-options", "nosniff"),
                ("x-frame-options", "SAMEORIGIN"),
                ("referrer-policy", "strict-origin-when-cross-origin"),
            ]
        );
        let st = sh(serde_json::json!({"profile": "strict"})).resolve();
        assert_eq!(
            st.hsts.as_deref(),
            Some("max-age=63072000; includeSubDomains")
        );
        let n = names(&st);
        assert!(n.contains(&("permissions-policy", "browsing-topics=()")));
        // Strict never sends the headers that can break a page.
        for h in [
            "content-security-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
        ] {
            assert!(!n.iter().any(|(k, _)| *k == h), "{h}");
        }
    }

    #[test]
    fn custom_changes_the_standard_set() {
        let c = sh(serde_json::json!({
            "profile": "custom",
            "hsts_max_age_seconds": 31536000,
            "hsts_include_subdomains": true,
            "hsts_preload": true,
            "frame_options": "deny",
            "referrer_policy": "",
            "content_security_policy": "default-src 'self'",
            "cross_origin_opener_policy": "same-origin",
            "cross_origin_resource_policy": "same-site",
        }))
        .resolve();
        assert_eq!(
            c.hsts.as_deref(),
            Some("max-age=31536000; includeSubDomains; preload")
        );
        assert_eq!(
            names(&c),
            [
                ("x-content-type-options", "nosniff"),
                ("x-frame-options", "DENY"),
                ("content-security-policy", "default-src 'self'"),
                ("cross-origin-opener-policy", "same-origin"),
                ("cross-origin-resource-policy", "same-site"),
            ]
        );
        let none = sh(serde_json::json!({"profile": "custom", "hsts_max_age_seconds": 0}));
        assert_eq!(none.resolve().hsts, None);
    }

    fn check(s: serde_json::Value) -> Vec<String> {
        let mut v = crate::Validator::default();
        v.security_headers("p", &sh(s));
        v.errors.into_iter().map(|e| e.path).collect()
    }

    #[test]
    fn validation_names_the_field() {
        assert!(check(serde_json::json!({"profile": "strict"})).is_empty());
        assert_eq!(
            check(serde_json::json!({"profile": "strict", "content_security_policy": "x"})),
            ["p"]
        );
        assert_eq!(
            check(serde_json::json!({"profile": "custom", "hsts_preload": true})),
            ["p.hsts_preload"]
        );
        assert_eq!(
            check(serde_json::json!({"profile": "custom", "hsts_max_age_seconds": 100000000})),
            ["p.hsts_max_age_seconds"]
        );
        assert_eq!(
            check(serde_json::json!({"profile": "custom", "referrer_policy": "everything"})),
            ["p.referrer_policy"]
        );
        assert!(
            check(serde_json::json!({"profile": "custom", "referrer_policy": "no-referrer, strict-origin"}))
                .is_empty()
        );
        assert_eq!(
            check(serde_json::json!({"profile": "custom", "content_security_policy": "a\nb"})),
            ["p.content_security_policy"]
        );
        assert!(serde_json::from_value::<SecurityHeaders>(serde_json::json!({})).is_err());
        assert!(
            serde_json::from_value::<SecurityHeaders>(serde_json::json!({"profile": "max"}))
                .is_err()
        );
    }
}
