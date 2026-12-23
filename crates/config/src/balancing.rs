//! What an operator has to say about an upstream because the gateway cannot
//! know it: which requests belong together ([`HashBy`]) and what a healthy
//! answer looks like ([`Statuses`]).

use crate::Upstream;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Longest `health_check.expect_body`, in bytes.
pub const MAX_EXPECT_BODY: usize = 256;

/// What `consistent_hash` keeps on one target. A request without it goes by
/// its client's address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HashBy {
    /// The client's address (IPv6 by its /64).
    #[default]
    Client,
    /// The path, without the query.
    Path,
    /// The path and the query.
    Uri,
    /// The value of this request header.
    Header(String),
    /// The value of this cookie.
    Cookie(String),
    /// The value of this query parameter.
    Query(String),
}

impl HashBy {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub(crate) fn is_client(&self) -> bool {
        *self == Self::Client
    }
}

/// Response statuses, as `200`, `"2xx"` or `"200-299, 401"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "StatusesDoc", into = "StatusesDoc")]
pub struct Statuses(Vec<(u16, u16)>);

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Statuses"))]
#[serde(untagged)]
enum StatusesDoc {
    /// One status.
    One(u16),
    /// Statuses, classes (`2xx`) and ranges (`200-299`), comma-separated.
    Several(String),
}

impl Statuses {
    const MOST: usize = 16;

    pub fn contains(&self, status: u16) -> bool {
        self.0.iter().any(|(lo, hi)| (*lo..=*hi).contains(&status))
    }
}

impl std::str::FromStr for Statuses {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let part = |p: &str| {
            let p = p.trim();
            let (lo, hi) = match (p.strip_suffix("xx"), p.split_once('-')) {
                (Some(class), _) => (format!("{class}00"), format!("{class}99")),
                (None, Some((lo, hi))) => (lo.trim().to_owned(), hi.trim().to_owned()),
                (None, None) => (p.to_owned(), p.to_owned()),
            };
            match (lo.parse::<u16>(), hi.parse::<u16>()) {
                (Ok(lo), Ok(hi)) if 200 <= lo && lo <= hi && hi <= 599 => Ok((lo, hi)),
                _ => Err(format!(
                    "'{p}' is not a status, class or range from 200 to 599 (such as 200, 2xx or 200-299)"
                )),
            }
        };
        let parts: Vec<_> = s.split(',').take(Self::MOST + 1).collect();
        if parts.len() > Self::MOST {
            return Err(format!("at most {} statuses and ranges", Self::MOST));
        }
        parts
            .into_iter()
            .map(part)
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl fmt::Display for Statuses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (lo, hi)) in self.0.iter().enumerate() {
            let comma = if i > 0 { ", " } else { "" };
            match hi - lo {
                0 => write!(f, "{comma}{lo}")?,
                99 if lo % 100 == 0 => write!(f, "{comma}{}xx", lo / 100)?,
                _ => write!(f, "{comma}{lo}-{hi}")?,
            }
        }
        Ok(())
    }
}

impl TryFrom<StatusesDoc> for Statuses {
    type Error = String;

    fn try_from(d: StatusesDoc) -> Result<Self, String> {
        match d {
            StatusesDoc::One(n) => n.to_string().parse(),
            StatusesDoc::Several(s) => s.parse(),
        }
    }
}

impl From<Statuses> for StatusesDoc {
    fn from(s: Statuses) -> Self {
        match s.0[..] {
            [(lo, hi)] if lo == hi => Self::One(lo),
            _ => Self::Several(s.to_string()),
        }
    }
}

impl crate::Validator {
    pub(crate) fn hash_by(&mut self, p: &str, u: &Upstream) {
        let at = format!("{p}.hash_by");
        let (HashBy::Header(name) | HashBy::Cookie(name) | HashBy::Query(name)) = &u.hash_by else {
            if !u.hash_by.is_client() && u.balancing != crate::Balancing::ConsistentHash {
                self.err(at, NEEDS_HASH);
            }
            return;
        };
        if u.balancing != crate::Balancing::ConsistentHash {
            self.err(at, NEEDS_HASH);
        } else if matches!(u.hash_by, HashBy::Query(_)) {
            if name.is_empty() || name.len() > 64 {
                self.err(at, "must be a parameter name of 1-64 bytes");
            }
        } else if !crate::api_gateway::header_name_ok(name) {
            self.err(
                at,
                "must be a name of 1-64 characters (letters, digits, '-', '_', '.')",
            );
        }
    }

    pub(crate) fn expect_body(&mut self, p: &str, text: Option<&str>) {
        if text.is_some_and(|t| t.is_empty() || t.len() > MAX_EXPECT_BODY) {
            self.err(
                format!("{p}.health_check.expect_body"),
                format!("must be 1 to {MAX_EXPECT_BODY} bytes"),
            );
        }
    }
}

const NEEDS_HASH: &str = "needs \"balancing\": \"consistent_hash\"";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GatewayConfig;
    use serde_json::{Value, json};

    fn doc(upstream: Value) -> Result<GatewayConfig, String> {
        let mut u = json!({"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:80"}]});
        for (k, v) in upstream.as_object().expect("an object") {
            u[k] = v.clone();
        }
        let c: GatewayConfig = serde_json::from_value(json!({"version": 1, "upstreams": [u]}))
            .map_err(|e| e.to_string())?;
        c.validate().map_err(|e| format!("{e:?}"))?;
        Ok(c)
    }

    #[test]
    fn statuses_read_and_write_back_the_same() {
        for (given, written) in [
            (json!(204), json!(204)),
            (json!("204"), json!(204)),
            (json!("2xx"), json!("2xx")),
            (json!("200-299"), json!("2xx")),
            (json!("200-399"), json!("200-399")),
            (json!(" 2xx ,401, 500 - 502"), json!("2xx, 401, 500-502")),
        ] {
            let s: Statuses = serde_json::from_value(given.clone()).expect("valid");
            assert_eq!(serde_json::to_value(&s).expect("json"), written, "{given}");
            let again: Statuses = serde_json::from_value(written).expect("valid");
            assert_eq!(s, again);
        }
        let s: Statuses = "2xx, 401".parse().expect("valid");
        assert!(s.contains(200) && s.contains(299) && s.contains(401));
        assert!(!s.contains(300) && !s.contains(400) && !s.contains(402));
        for bad in [
            json!(""),
            json!("xx"),
            json!("1xx"),
            json!("6xx"),
            json!("22xx"),
            json!(99),
            json!(100),
            json!(600),
            json!("299-200"),
            json!("200,"),
            json!("200-"),
            json!("-1"),
            json!("ok"),
            json!(true),
            json!(vec!["200"; 17].join(",")),
        ] {
            assert!(
                serde_json::from_value::<Statuses>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_hash_key_needs_the_hash_and_a_name() {
        let hash = |by: Value| doc(json!({"balancing": "consistent_hash", "hash_by": by}));
        for by in [
            json!("client"),
            json!("path"),
            json!("uri"),
            json!({"header": "X-User"}),
            json!({"cookie": "sid"}),
            json!({"query": "id"}),
        ] {
            let c = hash(by.clone()).expect("valid");
            let back = serde_json::to_value(&c.upstreams[0]).expect("json");
            let kept = if by == json!("client") {
                Value::Null
            } else {
                by
            };
            assert_eq!(back["hash_by"], kept);
        }
        for by in [
            json!("ip"),
            json!({"header": ""}),
            json!({"header": "a b"}),
            json!({"cookie": "a=b"}),
            json!({"query": ""}),
            json!({"header": "a", "cookie": "b"}),
        ] {
            assert!(hash(by.clone()).is_err(), "{by}");
        }
        for by in [json!("path"), json!({"header": "X-User"})] {
            let e = doc(json!({"hash_by": by})).expect_err("no hash");
            assert!(e.contains("consistent_hash"), "{e}");
        }
    }

    #[test]
    fn what_a_check_expects_is_checked() {
        let check = |c: Value| doc(json!({"health_check": c}));
        check(json!({"path": "/", "expect_status": "2xx", "expect_body": "\"ok\""}))
            .expect("valid");
        for c in [
            json!({"path": "/", "expect_body": ""}),
            json!({"path": "/", "expect_body": "x".repeat(MAX_EXPECT_BODY + 1)}),
            json!({"path": "/", "expect_status": 42}),
        ] {
            assert!(check(c.clone()).is_err(), "{c}");
        }
    }
}
