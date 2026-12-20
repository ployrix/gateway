//! The gateway document's WAF policy of one route (`routes[].waf`) and its
//! default fail mode (`waf.fail_mode`).
//!
//! The policy carries the same typed values as Ployrix's per-domain
//! [`WafSettings`]; exclusions have no ids (the document's order names
//! them) and no author or time (the admin process's audit log has those).
//! [`WafPolicy::settings`] gives the [`WafSettings`] the renderer takes.

use serde::{Deserialize, Serialize};

use crate::{
    DEFAULT_THRESHOLD, MAX_EXCLUSIONS, WafExclusion, WafMode, WafProfile, WafSettings, WafTarget,
};

/// What the gateway does with a protected route's requests while the WAF
/// is down. Detection always fails open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum WafFailMode {
    /// Answer 503: nothing reaches the application uninspected.
    #[default]
    Closed,
    /// Send requests straight to the application.
    Open,
}

impl WafFailMode {
    pub fn is_default(&self) -> bool {
        *self == Self::Closed
    }
}

const fn default_paranoia() -> u8 {
    1
}

const fn default_threshold() -> u16 {
    DEFAULT_THRESHOLD
}

fn is_one(v: &u8) -> bool {
    *v == 1
}

fn is_default_threshold(v: &u16) -> bool {
    *v == DEFAULT_THRESHOLD
}

/// One rule exclusion: remove `rule_id`, or remove `target` from it, for
/// the whole route or under `path_prefix` (the path the application gets,
/// after any rewrite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WafRuleExclusion {
    pub rule_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WafTarget>,
    /// Why (for people); never reaches the engine.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

/// A route's WAF policy: requests go through the WAF hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WafPolicy {
    /// `detect` (log, never block), `block`, or `off` (kept in the
    /// document, no hop).
    pub mode: WafMode,
    /// Blocking paranoia level, 1-4.
    #[serde(default = "default_paranoia", skip_serializing_if = "is_one")]
    pub paranoia: u8,
    /// Detection paranoia level, `paranoia..=4`; unset = `paranoia`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_paranoia: Option<u8>,
    /// Inbound anomaly score threshold, 1-100 (CRS's default 5).
    #[serde(
        default = "default_threshold",
        skip_serializing_if = "is_default_threshold"
    )]
    pub inbound_threshold: u16,
    #[serde(default, skip_serializing_if = "is_default_profile")]
    pub profile: WafProfile,
    /// With `block`: what happens while the WAF is down; unset = the
    /// document's `waf.fail_mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_mode: Option<WafFailMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<WafRuleExclusion>,
}

fn is_default_profile(p: &WafProfile) -> bool {
    *p == WafProfile::None
}

impl WafPolicy {
    /// Whether requests go through the WAF.
    pub fn is_on(&self) -> bool {
        self.mode != WafMode::Off
    }

    /// Whether requests go straight to the application while the WAF is
    /// down, with `default` the document's fail mode.
    pub fn fails_open(&self, default: WafFailMode) -> bool {
        self.mode == WafMode::Detect || self.fail_mode.unwrap_or(default) == WafFailMode::Open
    }

    /// The settings the renderer takes. Exclusion ids are the positions
    /// (1, 2, …): stable for an unchanged document, never rendered.
    pub fn settings(&self, default: WafFailMode) -> WafSettings {
        WafSettings {
            mode: self.mode,
            paranoia: self.paranoia,
            detection_paranoia: self.detection_paranoia,
            inbound_threshold: self.inbound_threshold,
            profile: self.profile,
            fail_open: self.mode == WafMode::Block
                && self.fail_mode.unwrap_or(default) == WafFailMode::Open,
            exclusions: self
                .exclusions
                .iter()
                .enumerate()
                .map(|(i, e)| WafExclusion {
                    id: uuid::Uuid::from_u128(i as u128 + 1),
                    rule_id: e.rule_id,
                    path_prefix: e.path_prefix.clone(),
                    target: e.target.clone(),
                    comment: e.comment.clone(),
                    created_at: String::new(),
                    created_by: None,
                })
                .collect(),
        }
    }

    /// Every problem, as `(field relative to the policy, message)`. The
    /// structure only: whether a rule is in the pinned CRS is checked by
    /// the admin process for new exclusions ([`crate::check_rule_id`]), so
    /// a document keeps loading after a CRS upgrade (the renderer skips and
    /// reports such rules).
    pub fn problems(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Err(m) = crate::validate_levels(
            self.paranoia,
            self.detection_paranoia,
            self.inbound_threshold,
        ) {
            let field = if m.contains("detection_paranoia") {
                "detection_paranoia"
            } else if m.contains("threshold") {
                "inbound_threshold"
            } else {
                "paranoia"
            };
            out.push((field.to_owned(), m.trim_start_matches("waf.").to_owned()));
        }
        if self.fail_mode == Some(WafFailMode::Closed) && self.mode == WafMode::Detect {
            out.push((
                "fail_mode".into(),
                "detect always fails open (it never blocks); use block to fail closed".into(),
            ));
        }
        if self.exclusions.len() > MAX_EXCLUSIONS {
            out.push((
                "exclusions".into(),
                format!("at most {MAX_EXCLUSIONS} exclusions"),
            ));
            return out;
        }
        for (i, e) in self.exclusions.iter().enumerate() {
            if let Err(m) = crate::validate_exclusion_shape(
                e.rule_id,
                e.path_prefix.as_deref(),
                e.target.as_ref(),
            ) {
                out.push((format!("exclusions[{i}]"), m));
            }
            if let Err(m) = crate::validate_comment(&e.comment) {
                out.push((format!("exclusions[{i}].comment"), m));
            }
            if self.exclusions[..i].iter().any(|o| {
                o.rule_id == e.rule_id && o.path_prefix == e.path_prefix && o.target == e.target
            }) {
                out.push((
                    format!("exclusions[{i}]"),
                    "the same exclusion is listed twice".into(),
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WafCollection;

    fn policy(mode: WafMode) -> WafPolicy {
        serde_json::from_value(serde_json::json!({ "mode": mode })).unwrap()
    }

    #[test]
    fn defaults_round_trip_and_unknown_fields() {
        let p = policy(WafMode::Block);
        assert_eq!(p.paranoia, 1);
        assert_eq!(p.inbound_threshold, 5);
        assert!(p.problems().is_empty());
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({"mode": "block"})
        );
        assert!(serde_json::from_str::<WafPolicy>(r#"{"mode":"block","seclang":"x"}"#).is_err());
        assert!(
            serde_json::from_str::<WafPolicy>(r#"{}"#).is_err(),
            "mode is required"
        );
        assert!(
            serde_json::from_str::<WafPolicy>(
                r#"{"mode":"block","exclusions":[{"rule_id":942100,"directive":"x"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn fail_modes() {
        let mut p = policy(WafMode::Block);
        assert!(!p.fails_open(WafFailMode::Closed));
        assert!(p.fails_open(WafFailMode::Open));
        assert!(!p.settings(WafFailMode::Closed).fail_open);
        assert!(p.settings(WafFailMode::Open).fail_open);
        p.fail_mode = Some(WafFailMode::Closed);
        assert!(!p.fails_open(WafFailMode::Open), "the route's choice wins");
        let mut d = policy(WafMode::Detect);
        assert!(d.fails_open(WafFailMode::Closed));
        assert!(!d.settings(WafFailMode::Open).fail_open);
        assert!(crate::validate_waf(&d.settings(WafFailMode::Open)).is_ok());
        d.fail_mode = Some(WafFailMode::Closed);
        assert_eq!(d.problems()[0].0, "fail_mode");
    }

    #[test]
    fn values_cannot_leave_their_slot() {
        let mut p = policy(WafMode::Block);
        p.paranoia = 5;
        p.inbound_threshold = 0;
        p.exclusions = vec![
            WafRuleExclusion {
                rule_id: 942_100,
                path_prefix: Some("/a\"; SecRuleEngine Off".into()),
                target: None,
                comment: String::new(),
            },
            WafRuleExclusion {
                rule_id: 942_100,
                path_prefix: None,
                target: Some(WafTarget {
                    collection: WafCollection::Args,
                    name: "x\"\nSecRuleEngine Off".into(),
                }),
                comment: "line\nbreak".into(),
            },
            WafRuleExclusion {
                rule_id: 949_110,
                path_prefix: None,
                target: None,
                comment: String::new(),
            },
            WafRuleExclusion {
                rule_id: 942_100,
                path_prefix: Some("/api".into()),
                target: None,
                comment: String::new(),
            },
            WafRuleExclusion {
                rule_id: 942_100,
                path_prefix: Some("/api".into()),
                target: None,
                comment: String::new(),
            },
        ];
        let fields: Vec<String> = p.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(
            fields,
            [
                "paranoia",
                "exclusions[0]",
                "exclusions[1]",
                "exclusions[1].comment",
                "exclusions[2]",
                "exclusions[4]"
            ]
        );
        p.exclusions = (0..101)
            .map(|i| WafRuleExclusion {
                rule_id: 942_100 + i,
                path_prefix: None,
                target: None,
                comment: String::new(),
            })
            .collect();
        p.paranoia = 1;
        p.inbound_threshold = 5;
        assert_eq!(p.problems()[0].0, "exclusions");
    }

    #[test]
    fn settings_render_like_ployrix_settings() {
        let mut p = policy(WafMode::Block);
        p.profile = WafProfile::Wordpress;
        p.exclusions = vec![WafRuleExclusion {
            rule_id: 942_100,
            path_prefix: Some("/api".into()),
            target: None,
            comment: "never rendered".into(),
        }];
        let s = p.settings(WafFailMode::Closed);
        assert!(crate::validate_waf(&s).is_ok());
        let (d, skipped) = crate::render::directives(&s, crate::render::SITE_HEADER);
        assert!(skipped.is_empty());
        assert!(d.contains("ctl:ruleRemoveById=942100"));
        assert!(!d.contains("never rendered"));
    }
}
