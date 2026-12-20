//! Web application firewall settings of one site (a Ployrix domain, or a
//! gateway route through [`crate::policy::WafPolicy`]): a mode, the CRS
//! paranoia level and anomaly threshold, an application profile and typed
//! rule exclusions.
//!
//! Nobody writes SecLang. Every value here is a number, an enum or a string
//! limited to characters that cannot leave the slot the renderer puts it in
//! ([`crate::render::directives`]).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// At most this many exclusions per domain.
pub const MAX_EXCLUSIONS: usize = 100;
/// Longest exclusion comment, in characters.
pub const MAX_COMMENT: usize = 200;
/// Longest target name (an argument, cookie or header name).
pub const MAX_TARGET_NAME: usize = 64;
/// Inbound anomaly threshold range.
pub const MIN_THRESHOLD: u16 = 1;
pub const MAX_THRESHOLD: u16 = 100;
/// CRS's default inbound threshold; the dashboard warns below it.
pub const DEFAULT_THRESHOLD: u16 = 5;
/// The outbound threshold, fixed while response bodies are not inspected.
pub const OUTBOUND_THRESHOLD: u16 = 4;

/// Off, detection only (log, never block), or blocking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WafMode {
    #[default]
    Off,
    Detect,
    Block,
}

impl WafMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WafMode::Off => "off",
            WafMode::Detect => "detect",
            WafMode::Block => "block",
        }
    }
}

/// A CRS application plugin (rule exclusions for a known application).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WafProfile {
    #[default]
    None,
    Wordpress,
}

impl WafProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            WafProfile::None => "none",
            WafProfile::Wordpress => "wordpress",
        }
    }
}

/// Which collection an exclusion's target belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WafCollection {
    Args,
    ArgsNames,
    RequestCookies,
    RequestHeaders,
}

impl WafCollection {
    /// The SecLang variable name.
    pub fn variable(self) -> &'static str {
        match self {
            WafCollection::Args => "ARGS",
            WafCollection::ArgsNames => "ARGS_NAMES",
            WafCollection::RequestCookies => "REQUEST_COOKIES",
            WafCollection::RequestHeaders => "REQUEST_HEADERS",
        }
    }

    /// The collection named by a SecLang variable, as Coraza logs it.
    pub fn from_variable(v: &str) -> Option<Self> {
        match v {
            "ARGS" => Some(WafCollection::Args),
            "ARGS_NAMES" => Some(WafCollection::ArgsNames),
            "REQUEST_COOKIES" => Some(WafCollection::RequestCookies),
            "REQUEST_HEADERS" => Some(WafCollection::RequestHeaders),
            _ => None,
        }
    }
}

/// One variable a rule no longer looks at: `ARGS:<name>` and so on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WafTarget {
    pub collection: WafCollection,
    /// `[A-Za-z0-9_.-]{1,64}`; header names lowercase.
    pub name: String,
}

/// A rule exclusion: remove `rule_id`, or remove `target` from it, for the
/// whole domain or under `path_prefix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafExclusion {
    /// Assigned by Ployrix; omitted (nil) for a new exclusion in a request.
    #[serde(default)]
    pub id: Uuid,
    pub rule_id: u32,
    /// Canonical path prefix (`/wp-admin`), matched against the path the app
    /// receives (after `strip_prefix` and `internal_path`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WafTarget>,
    /// Kept in Ployrix's store only, never in the engine's directives.
    #[serde(default)]
    pub comment: String,
    /// RFC 3339.
    #[serde(default)]
    pub created_at: String,
    /// Who made it (a user's name or email), for the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

const fn default_paranoia() -> u8 {
    1
}

const fn default_threshold() -> u16 {
    DEFAULT_THRESHOLD
}

/// The firewall settings of one site. Absent (Ployrix's `DomainRules::waf`
/// is `None`) means off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafSettings {
    #[serde(default)]
    pub mode: WafMode,
    /// Blocking paranoia level, 1-4.
    #[serde(default = "default_paranoia")]
    pub paranoia: u8,
    /// Detection paranoia level, `paranoia..=4`; `None` = `paranoia`.
    /// Higher-level matches are logged without counting towards a block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_paranoia: Option<u8>,
    /// Inbound anomaly score threshold, 1-100.
    #[serde(default = "default_threshold")]
    pub inbound_threshold: u16,
    #[serde(default)]
    pub profile: WafProfile,
    /// With `block`: when the firewall is down, send traffic to the app
    /// instead of answering 503. `detect` always fails open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fail_open: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<WafExclusion>,
}

impl Default for WafSettings {
    fn default() -> Self {
        WafSettings {
            mode: WafMode::Off,
            paranoia: default_paranoia(),
            detection_paranoia: None,
            inbound_threshold: DEFAULT_THRESHOLD,
            profile: WafProfile::None,
            fail_open: false,
            exclusions: Vec::new(),
        }
    }
}

impl WafSettings {
    /// Whether requests go through the firewall.
    pub fn is_on(&self) -> bool {
        self.mode != WafMode::Off
    }

    /// The detection paranoia level actually used.
    pub fn detection_level(&self) -> u8 {
        self.detection_paranoia.unwrap_or(self.paranoia)
    }

    /// Whether Traefik sends the domain's traffic to the app when the
    /// firewall is down.
    pub fn fails_open(&self) -> bool {
        self.mode == WafMode::Detect || self.fail_open
    }

    /// The recommended settings for a new WordPress site (Q1): detection
    /// only, paranoia 1, threshold 5, the WordPress profile.
    pub fn wordpress_default() -> Self {
        WafSettings {
            mode: WafMode::Detect,
            profile: WafProfile::Wordpress,
            ..WafSettings::default()
        }
    }
}

/// Whether removing `rule_id` would silently turn the firewall off: CRS's
/// setup and initialization (900000-901999), the blocking evaluation
/// (949xxx, 959xxx) and the reporting rules (980xxx). `mode: off` exists for
/// that.
pub fn is_protected_rule(rule_id: u32) -> bool {
    matches!(rule_id, 900_000..=901_999 | 949_000..=949_999 | 959_000..=959_999 | 980_000..=980_999)
}

/// Whether `rule_id` can be the subject of a new exclusion: in the pinned
/// CRS and not protected. Stored exclusions of a rule that is gone after an
/// upgrade are skipped when rendering, not refused.
pub fn check_rule_id(rule_id: u32) -> Result<(), String> {
    if is_protected_rule(rule_id) {
        return Err(format!(
            "rule {rule_id} is part of CRS's setup, scoring or reporting and cannot be excluded; set the mode to off instead"
        ));
    }
    if crate::crs::message(rule_id).is_none() {
        return Err(format!(
            "rule {rule_id} is not in OWASP CRS {}",
            crate::image::CRS_VERSION
        ));
    }
    Ok(())
}

/// A target name: `[A-Za-z0-9_.-]{1,64}`. No `:`, `;`, `,`, `"`, `|`, space
/// or `/`, so it cannot leave `ctl:…;ARGS:<name>` or `"!ARGS:<name>"`.
pub fn validate_target_name(name: &str) -> Result<(), &'static str> {
    if !(1..=MAX_TARGET_NAME).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err("must be 1 to 64 letters, digits, '_', '.' or '-'");
    }
    Ok(())
}

/// A comment: at most 200 characters, no control characters.
pub fn validate_comment(comment: &str) -> Result<(), String> {
    if comment.chars().count() > MAX_COMMENT {
        return Err(format!("a comment has at most {MAX_COMMENT} characters"));
    }
    if comment.chars().any(char::is_control) {
        return Err("a comment cannot contain control characters (line breaks, tabs)".into());
    }
    Ok(())
}

/// Brings user input to the form [`validate_waf`] accepts: header names
/// lowercase, path prefixes canonical, comments trimmed. Values that cannot
/// be made canonical are left for validation to refuse.
pub fn normalize(settings: &mut WafSettings) {
    for e in &mut settings.exclusions {
        if let Some(t) = &mut e.target
            && t.collection == WafCollection::RequestHeaders
        {
            t.name.make_ascii_lowercase();
        }
        if let Some(p) = &e.path_prefix {
            match crate::canonical_path(p) {
                Ok(c) if c == "/" => e.path_prefix = None,
                Ok(c) => e.path_prefix = Some(c),
                Err(_) => {}
            }
        }
        let trimmed = e.comment.trim();
        if trimmed.len() != e.comment.len() {
            e.comment = trimmed.to_owned();
        }
    }
}

/// Validates the structure of a domain's settings. Whether each rule id is
/// in the pinned CRS is checked separately ([`check_rule_id`]) for new
/// exclusions only, so stored rules keep loading after a CRS upgrade.
pub fn validate_waf(s: &WafSettings) -> Result<(), String> {
    validate_levels(s.paranoia, s.detection_paranoia, s.inbound_threshold)?;
    if s.fail_open && s.mode != WafMode::Block {
        return Err("waf.fail_open applies only to mode block (detect always fails open)".into());
    }
    if s.exclusions.len() > MAX_EXCLUSIONS {
        return Err(format!("at most {MAX_EXCLUSIONS} firewall exclusions"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for e in &s.exclusions {
        if !ids.insert(e.id) {
            return Err(format!("exclusion {} is given twice", e.id));
        }
        validate_exclusion_shape(e.rule_id, e.path_prefix.as_deref(), e.target.as_ref())?;
        validate_comment(&e.comment)?;
        if e.created_at.len() > 40
            || !e
                .created_at
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'.' | b'+'))
        {
            return Err("exclusion created_at must be an RFC 3339 time".into());
        }
        if let Some(by) = &e.created_by
            && (by.chars().count() > 200 || by.chars().any(char::is_control))
        {
            return Err("exclusion created_by is too long".into());
        }
    }
    Ok(())
}

/// The paranoia levels and the inbound threshold.
pub fn validate_levels(
    paranoia: u8,
    detection_paranoia: Option<u8>,
    inbound_threshold: u16,
) -> Result<(), String> {
    if !(1..=4).contains(&paranoia) {
        return Err("waf.paranoia must be 1 to 4".into());
    }
    if let Some(d) = detection_paranoia
        && !(paranoia..=4).contains(&d)
    {
        return Err(format!(
            "waf.detection_paranoia must be {paranoia} to 4 (at least the blocking level)"
        ));
    }
    if !(MIN_THRESHOLD..=MAX_THRESHOLD).contains(&inbound_threshold) {
        return Err(format!(
            "waf.inbound_threshold must be {MIN_THRESHOLD} to {MAX_THRESHOLD}"
        ));
    }
    Ok(())
}

/// The parts of an exclusion that reach the directives: a rule id that is
/// not protected, a canonical path prefix other than `/`, a target name
/// that cannot leave its slot (header names lowercase). Whether the rule is
/// in the pinned CRS is [`check_rule_id`]'s question.
pub fn validate_exclusion_shape(
    rule_id: u32,
    path_prefix: Option<&str>,
    target: Option<&WafTarget>,
) -> Result<(), String> {
    if rule_id == 0 || rule_id > 999_999 {
        return Err(format!("exclusion rule id {rule_id} is not a CRS rule id"));
    }
    if is_protected_rule(rule_id) {
        return Err(format!(
            "rule {rule_id} is part of CRS's setup, scoring or reporting and cannot be excluded"
        ));
    }
    if let Some(p) = path_prefix {
        let c = crate::canonical_path(p).map_err(|m| format!("exclusion path {m}"))?;
        if c != p || c == "/" {
            return Err(format!(
                "exclusion path must be written as {c} (leave it empty for the whole domain)"
            ));
        }
    }
    if let Some(t) = target {
        validate_target_name(&t.name)
            .map_err(|m| format!("exclusion target name {:?} {m}", t.name))?;
        if t.collection == WafCollection::RequestHeaders
            && t.name.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(format!(
                "exclusion header name must be lowercase: {}",
                t.name.to_ascii_lowercase()
            ));
        }
    }
    Ok(())
}

/// Two exclusions that do the same thing (same rule, path and target).
pub fn same_effect(a: &WafExclusion, b: &WafExclusion) -> bool {
    a.rule_id == b.rule_id && a.path_prefix == b.path_prefix && a.target == b.target
}

#[cfg(test)]
mod tests {
    use super::*;

    fn excl(rule_id: u32) -> WafExclusion {
        WafExclusion {
            id: Uuid::from_u128(u128::from(rule_id)),
            rule_id,
            path_prefix: None,
            target: None,
            comment: String::new(),
            created_at: "2026-12-06T10:00:00Z".into(),
            created_by: None,
        }
    }

    #[test]
    fn defaults_and_old_json() {
        let s: WafSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, WafSettings::default());
        assert!(!s.is_on());
        assert_eq!(s.paranoia, 1);
        assert_eq!(s.inbound_threshold, 5);
        assert_eq!(s.detection_level(), 1);
        assert!(validate_waf(&s).is_ok());
        let wp = WafSettings::wordpress_default();
        assert_eq!(wp.mode, WafMode::Detect);
        assert_eq!(wp.profile, WafProfile::Wordpress);
        assert!(validate_waf(&wp).is_ok());
        assert!(wp.fails_open());
        // Unknown fields are refused, like the rest of DomainRules.
        assert!(serde_json::from_str::<WafSettings>(r#"{"mode":"block","seclang":"x"}"#).is_err());
        assert!(serde_json::from_str::<WafSettings>(r#"{"mode":"panic"}"#).is_err());
    }

    #[test]
    fn levels_thresholds_and_fail_open() {
        let mut s = WafSettings {
            mode: WafMode::Block,
            ..WafSettings::default()
        };
        for p in [0, 5, 255] {
            s.paranoia = p;
            assert!(validate_waf(&s).is_err(), "{p}");
        }
        s.paranoia = 2;
        s.detection_paranoia = Some(1);
        assert!(validate_waf(&s).is_err());
        s.detection_paranoia = Some(4);
        assert!(validate_waf(&s).is_ok());
        assert_eq!(s.detection_level(), 4);
        s.detection_paranoia = Some(5);
        assert!(validate_waf(&s).is_err());
        s.detection_paranoia = None;
        for t in [0, 101, 1000] {
            s.inbound_threshold = t;
            assert!(validate_waf(&s).is_err(), "{t}");
        }
        s.inbound_threshold = 1;
        assert!(validate_waf(&s).is_ok());
        s.fail_open = true;
        assert!(validate_waf(&s).is_ok());
        assert!(s.fails_open());
        s.mode = WafMode::Detect;
        assert!(validate_waf(&s).is_err());
        s.mode = WafMode::Off;
        assert!(validate_waf(&s).is_err());
    }

    #[test]
    fn protected_and_unknown_rules() {
        for id in [900_000, 900_990, 901_100, 949_110, 959_100, 980_170] {
            assert!(is_protected_rule(id), "{id}");
            assert!(check_rule_id(id).is_err(), "{id}");
            let s = WafSettings {
                exclusions: vec![excl(id)],
                ..WafSettings::default()
            };
            assert!(validate_waf(&s).is_err(), "{id}");
        }
        assert!(check_rule_id(942_100).is_ok());
        assert!(check_rule_id(942_999).is_err());
        assert!(check_rule_id(9990).is_err());
        // Structure only: an id gone after an upgrade still loads.
        let s = WafSettings {
            exclusions: vec![excl(942_999)],
            ..WafSettings::default()
        };
        assert!(validate_waf(&s).is_ok());
        let s = WafSettings {
            exclusions: vec![excl(0)],
            ..WafSettings::default()
        };
        assert!(validate_waf(&s).is_err());
    }

    #[test]
    fn at_most_a_hundred_exclusions() {
        let mut s = WafSettings {
            exclusions: (0..100).map(|i| excl(942_100 + i)).collect(),
            ..WafSettings::default()
        };
        assert!(validate_waf(&s).is_ok());
        s.exclusions.push(excl(941_100));
        assert!(validate_waf(&s).is_err());
        let mut twice = excl(942_100);
        twice.id = s.exclusions[0].id;
        let s = WafSettings {
            exclusions: vec![s.exclusions[0].clone(), twice],
            ..WafSettings::default()
        };
        assert!(validate_waf(&s).is_err());
    }

    #[test]
    fn hostile_target_names_and_paths_are_refused() {
        for bad in [
            "",
            "a\"b",
            "a;b",
            "a,b",
            "a:b",
            "a b",
            "a|b",
            "a/b",
            "a\nb",
            "a%22",
            "ä",
            "a\u{202e}b",
            "x\"\nSecRuleEngine Off",
            &"a".repeat(65),
        ] {
            assert!(validate_target_name(bad).is_err(), "{bad:?}");
            let mut e = excl(942_100);
            e.target = Some(WafTarget {
                collection: WafCollection::Args,
                name: bad.to_owned(),
            });
            let s = WafSettings {
                exclusions: vec![e],
                ..WafSettings::default()
            };
            assert!(validate_waf(&s).is_err(), "{bad:?}");
        }
        for ok in ["id", "user_login", "a.b-c_d", "pass1-text"] {
            assert!(validate_target_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "wp-admin", "/a\"b", "/a;b", "/a b", "/a%2fb", "/a\nb", "/a/../b", "/ä", "/a/",
        ] {
            let mut e = excl(942_100);
            e.path_prefix = Some(bad.to_owned());
            let s = WafSettings {
                exclusions: vec![e],
                ..WafSettings::default()
            };
            assert!(validate_waf(&s).is_err(), "{bad:?}");
        }
        let mut e = excl(942_100);
        e.path_prefix = Some("/wp-admin".into());
        let s = WafSettings {
            exclusions: vec![e],
            ..WafSettings::default()
        };
        assert!(validate_waf(&s).is_ok());
    }

    #[test]
    fn normalize_lowercases_headers_and_canonicalizes_paths() {
        let mut e = excl(920_350);
        e.target = Some(WafTarget {
            collection: WafCollection::RequestHeaders,
            name: "User-Agent".into(),
        });
        e.path_prefix = Some(" /api/ ".into());
        e.comment = "  false positive  ".into();
        let mut root = excl(942_100);
        root.path_prefix = Some("/".into());
        let mut s = WafSettings {
            exclusions: vec![e, root],
            ..WafSettings::default()
        };
        // Upper case header names are refused before normalizing.
        assert!(validate_waf(&s).is_err());
        normalize(&mut s);
        assert_eq!(s.exclusions[0].target.as_ref().unwrap().name, "user-agent");
        assert_eq!(s.exclusions[0].path_prefix.as_deref(), Some("/api"));
        assert_eq!(s.exclusions[0].comment, "false positive");
        assert_eq!(s.exclusions[1].path_prefix, None);
        assert!(validate_waf(&s).is_ok());
        // Argument names keep their case.
        let mut a = excl(942_100);
        a.target = Some(WafTarget {
            collection: WafCollection::Args,
            name: "UserName".into(),
        });
        let mut s = WafSettings {
            exclusions: vec![a],
            ..WafSettings::default()
        };
        normalize(&mut s);
        assert_eq!(s.exclusions[0].target.as_ref().unwrap().name, "UserName");
    }

    #[test]
    fn comments() {
        assert!(validate_comment("WordPress media upload, ticket 42").is_ok());
        assert!(validate_comment(&"x".repeat(200)).is_ok());
        assert!(validate_comment(&"x".repeat(201)).is_err());
        assert!(validate_comment("a\nb").is_err());
        assert!(validate_comment("a\u{7}b").is_err());
    }

    #[test]
    fn collections_round_trip() {
        for c in [
            WafCollection::Args,
            WafCollection::ArgsNames,
            WafCollection::RequestCookies,
            WafCollection::RequestHeaders,
        ] {
            assert_eq!(WafCollection::from_variable(c.variable()), Some(c));
        }
        assert_eq!(WafCollection::from_variable("TX"), None);
        let t: WafTarget =
            serde_json::from_str(r#"{"collection":"request_cookies","name":"sid"}"#).unwrap();
        assert_eq!(t.collection, WafCollection::RequestCookies);
    }
}
