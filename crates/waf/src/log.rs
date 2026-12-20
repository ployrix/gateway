//! Caddy's JSON log into [`WafEvent`]s: rule ids, variable names, method,
//! path without the query, score and action. Matched data, query strings
//! and anything else from the request are dropped inside the parser, so
//! nothing that stores or shows events ever holds them.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::WafCollection;
use crate::render::{REPORT_RULE_ID, valid_site_id};

/// At most this many rules per event are kept.
pub const MAX_RULES_PER_EVENT: usize = 20;
/// Longest path kept in an event.
pub const MAX_EVENT_PATH: usize = 256;

/// Blocked (the engine interrupted the request) or only detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WafAction {
    Blocked,
    Detected,
}

impl WafAction {
    pub fn as_str(self) -> &'static str {
        match self {
            WafAction::Blocked => "blocked",
            WafAction::Detected => "detected",
        }
    }
}

/// One rule that matched, and the variable it matched in (its name only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafRuleHit {
    pub id: u32,
    /// `ARGS:id`, `REQUEST_HEADERS:user-agent`…; never the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// One request the WAF reported (blocked, or reaching the threshold in
/// detection). Nothing from the request but its method, path without the
/// query, client address and the names of matched variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafEvent {
    /// Coraza's transaction id (also on the block page).
    pub tx_id: String,
    /// Unix seconds.
    pub time: i64,
    /// The site header's value: a Ployrix domain id or a gateway route id.
    pub site: String,
    pub client_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub path: String,
    pub action: WafAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    pub rules: Vec<WafRuleHit>,
}

#[derive(Debug, Default)]
struct Pending {
    rules: Vec<WafRuleHit>,
    blocked: bool,
}

/// Groups Caddy's JSON log lines by transaction into events. Keeps at most
/// [`LogParser::MAX_PENDING`] unfinished transactions.
#[derive(Debug, Default)]
pub struct LogParser {
    pending: HashMap<String, Pending>,
    order: VecDeque<String>,
}

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    ts: f64,
    #[serde(default)]
    logger: String,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    unique_id: Option<String>,
}

impl LogParser {
    pub const MAX_PENDING: usize = 4096;

    pub fn new() -> Self {
        LogParser::default()
    }

    /// Reads one log line; returns an event when it completes one.
    pub fn feed(&mut self, line: &str) -> Option<WafEvent> {
        let l: Line = serde_json::from_str(line).ok()?;
        if l.logger != "http.handlers.waf" {
            return None;
        }
        if l.msg == "WAF rule violation detected" {
            let uid = l.unique_id.filter(|u| valid_tx_id(u))?;
            self.entry(&uid).blocked = true;
            return None;
        }
        let rest = l.msg.strip_prefix("[client \"")?;
        let (client, rest) = rest.split_once("\"] Coraza: ")?;
        let uid = field_last(rest, "unique_id").filter(|u| valid_tx_id(u))?;
        let id = rule_id_of(rest)?;
        if id == REPORT_RULE_ID {
            let marker = rest.split_once(" [file \"")?.0;
            let p = self.pending.remove(&uid).unwrap_or_default();
            self.order.retain(|u| u != &uid);
            return report(marker, rest, client, &uid, l.ts, p);
        }
        if crate::is_protected_rule(id) {
            return None;
        }
        let target = field_first_after_id(rest, "data").and_then(|d| target_of(&d));
        let p = self.entry(&uid);
        if p.rules.len() < MAX_RULES_PER_EVENT && !p.rules.iter().any(|r| r.id == id) {
            p.rules.push(WafRuleHit { id, target });
        }
        None
    }

    fn entry(&mut self, uid: &str) -> &mut Pending {
        if !self.pending.contains_key(uid) {
            if self.order.len() >= Self::MAX_PENDING
                && let Some(old) = self.order.pop_front()
            {
                self.pending.remove(&old);
            }
            self.order.push_back(uid.to_owned());
        }
        self.pending.entry(uid.to_owned()).or_default()
    }
}

/// The event of a reporting-rule line.
fn report(
    marker: &str,
    rest: &str,
    client: &str,
    uid: &str,
    ts: f64,
    p: Pending,
) -> Option<WafEvent> {
    // "Warning. ployrix-waf site=<uuid> method=<M> score=<n>"
    let m = marker.split_once("ployrix-waf ")?.1;
    let mut site = None;
    let mut method = None;
    let mut score = None;
    for part in m.split(' ') {
        if let Some(v) = part.strip_prefix("site=") {
            site = Some(v).filter(|v| valid_site_id(v)).map(str::to_owned);
        } else if let Some(v) = part.strip_prefix("method=") {
            method = Some(v)
                .filter(|v| {
                    (1..=16).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_uppercase())
                })
                .map(str::to_owned);
        } else if let Some(v) = part.strip_prefix("score=") {
            score = v.parse::<u32>().ok();
        }
    }
    let client_ip = client.parse::<std::net::IpAddr>().ok()?.to_string();
    let uri = field_last(rest, "uri").unwrap_or_default();
    Some(WafEvent {
        tx_id: uid.to_owned(),
        time: if ts.is_finite() && ts > 0.0 {
            ts as i64
        } else {
            0
        },
        site: site?,
        client_ip,
        method,
        path: clean_path(&uri),
        action: if p.blocked {
            WafAction::Blocked
        } else {
            WafAction::Detected
        },
        score,
        rules: p.rules,
    })
}

/// The path of a logged URI: cut at `?` (the query never leaves), printable
/// ASCII only, at most [`MAX_EVENT_PATH`] characters.
fn clean_path(uri: &str) -> String {
    let path = uri.split(['?', '#']).next().unwrap_or("");
    let cleaned: String = path
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_EVENT_PATH)
        .collect();
    if cleaned.starts_with('/') {
        cleaned
    } else {
        format!(
            "/{}",
            cleaned.chars().take(MAX_EVENT_PATH - 1).collect::<String>()
        )
    }
}

fn valid_tx_id(u: &str) -> bool {
    (1..=64).contains(&u.len()) && u.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// `[name "value"]`, the last one in `s` (the fields Coraza writes last
/// come after every request-controlled field).
fn field_last(s: &str, name: &str) -> Option<String> {
    let key = format!("[{name} \"");
    let i = s.rfind(&key)? + key.len();
    let end = s[i..].find("\"]")?;
    Some(s[i..i + end].to_owned())
}

/// The rule id: the first `[id "…"]` after the first `[file "…"]` (the
/// rule's own message comes before it, matched data after it).
fn rule_id_of(s: &str) -> Option<u32> {
    let after_file = &s[s.find(" [file \"")?..];
    let i = after_file.find("[id \"")? + 5;
    let end = after_file[i..].find('"')?;
    after_file[i..i + end].parse().ok()
}

/// `[name "value"]`, the first one after the rule id.
fn field_first_after_id(s: &str, name: &str) -> Option<String> {
    let after_file = &s[s.find(" [file \"")?..];
    let after_id = &after_file[after_file.find("[id \"")?..];
    let key = format!("[{name} \"");
    let i = after_id.find(&key)? + key.len();
    let end = after_id[i..].find("\"] [")?;
    Some(after_id[i..i + end].to_owned())
}

/// `ARGS:id` from `… found within ARGS:id: …`; the matched value is never
/// looked at.
fn target_of(data: &str) -> Option<String> {
    let rest = data.split_once("found within ")?.1;
    let (var, rest) = rest.split_once(':')?;
    let collection = WafCollection::from_variable(var)?;
    let name = rest.split_once(':')?.0;
    crate::validate_target_name(name).ok()?;
    let name = if collection == WafCollection::RequestHeaders {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    };
    Some(format!("{}:{name}", collection.variable()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK_LINES: &str = r#"{"level":"warn","ts":1796550293.4823382,"logger":"http.handlers.waf","msg":"[client \"192.168.215.1\"] Coraza: Warning. Host header is a numeric IP address [file \"/opt/coraza/owasp-crs/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf\"] [line \"2581\"] [id \"920350\"] [rev \"\"] [msg \"Host header is a numeric IP address\"] [data \"127.0.0.1:39080\"] [severity \"warning\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [tag \"application-multi\"] [tag \"paranoia-level/1\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=hunter2secret\"] [unique_id \"qfNTZHBaXeeBilBt\"]"}
{"level":"error","ts":1796550293.4833024,"logger":"http.handlers.waf","msg":"[client \"192.168.215.1\"] Coraza: Warning. SQL Injection Attack Detected via libinjection [file \"/opt/coraza/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"] [line \"9974\"] [id \"942100\"] [rev \"\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&sos found within ARGS:id: 1' OR '1'='1 password=hunter2secret\"] [severity \"critical\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [tag \"attack-sqli\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=hunter2secret\"] [unique_id \"qfNTZHBaXeeBilBt\"]"}
{"level":"warn","ts":1796550293.4857879,"logger":"http.handlers.waf","msg":"[client \"192.168.215.1\"] Coraza: Access denied (phase 2). Inbound Anomaly Score Exceeded (Total Score: 8) [file \"/opt/coraza/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf\"] [line \"12796\"] [id \"949110\"] [rev \"\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 8)\"] [data \"\"] [severity \"unknown\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [tag \"anomaly-evaluation\"] [tag \"OWASP_CRS\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=hunter2secret\"] [unique_id \"qfNTZHBaXeeBilBt\"]"}
{"level":"error","ts":1796550293.4858093,"logger":"http.handlers.waf","msg":"WAF rule violation detected","hostname":"127.0.0.1:39080","uri":"/login?id=1'%20OR%20'1'='1&password=hunter2secret","client_ip":"192.168.215.1","unique_id":"qfNTZHBaXeeBilBt"}
{"level":"warn","ts":1796550293.4858472,"logger":"http.handlers.waf","msg":"[client \"192.168.215.1\"] Coraza: Warning. Anomaly Scores: (Inbound Scores: blocking=8, detection=8, per_pl=8-0-0-0, threshold=5) [file \"/opt/coraza/owasp-crs/rules/RESPONSE-980-CORRELATION.conf\"] [line \"15139\"] [id \"980170\"] [rev \"\"] [msg \"Anomaly Scores\"] [data \"\"] [severity \"unknown\"] [ver \"OWASP_CRS/4.25.2\"] [maturity \"0\"] [accuracy \"0\"] [tag \"reporting\"] [tag \"OWASP_CRS\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=hunter2secret\"] [unique_id \"qfNTZHBaXeeBilBt\"]"}
{"level":"warn","ts":1796550293.49,"logger":"http.handlers.waf","msg":"[client \"192.168.215.1\"] Coraza: Warning. ployrix-waf site=aaaaaaaa-0000-0000-0000-000000000000 method=POST score=8 [file \"\"] [line \"15181\"] [id \"9990\"] [rev \"\"] [msg \"ployrix-waf site=aaaaaaaa-0000-0000-0000-000000000000 method=POST score=8\"] [data \"\"] [severity \"unknown\"] [ver \"\"] [maturity \"0\"] [accuracy \"0\"] [hostname \"\"] [uri \"/login?id=1'%20OR%20'1'='1&password=hunter2secret\"] [unique_id \"qfNTZHBaXeeBilBt\"]"}"#;

    #[test]
    fn parses_a_blocked_request_and_drops_query_and_matched_data() {
        let mut p = LogParser::new();
        let events: Vec<_> = BLOCK_LINES.lines().filter_map(|l| p.feed(l)).collect();
        assert_eq!(events.len(), 1);
        let e = &events[0];
        assert_eq!(e.tx_id, "qfNTZHBaXeeBilBt");
        assert_eq!(e.time, 1_796_550_293);
        assert_eq!(e.site, "aaaaaaaa-0000-0000-0000-000000000000");
        assert_eq!(e.client_ip, "192.168.215.1");
        assert_eq!(e.method.as_deref(), Some("POST"));
        assert_eq!(e.path, "/login");
        assert_eq!(e.action, WafAction::Blocked);
        assert_eq!(e.score, Some(8));
        assert_eq!(
            e.rules,
            vec![
                WafRuleHit {
                    id: 920_350,
                    target: None
                },
                WafRuleHit {
                    id: 942_100,
                    target: Some("ARGS:id".into())
                },
            ]
        );
        // Neither the password-like value nor the query reaches the output.
        let out = serde_json::to_string(&events).unwrap();
        for secret in ["hunter2secret", "OR", "1'", "password", "s&sos", "%20"] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(p.pending.is_empty());
    }

    #[test]
    fn detection_without_violation_and_hostile_lines() {
        let mut p = LogParser::new();
        let detect = BLOCK_LINES
            .lines()
            .filter(|l| !l.contains("WAF rule violation detected"))
            .map(|l| l.replace("method=POST", "method=GET"));
        let events: Vec<_> = detect.filter_map(|l| p.feed(&l)).collect();
        assert_eq!(events[0].action, WafAction::Detected);
        assert_eq!(events[0].method.as_deref(), Some("GET"));
        // Lines of other loggers, broken JSON, a bad transaction id, a
        // marker with a site that is not a uuid: nothing.
        for bad in [
            "not json",
            r#"{"logger":"http.log.access","msg":"handled request"}"#,
            r#"{"logger":"http.handlers.waf","msg":"WAF rule violation detected","unique_id":"bad id!"}"#,
            &BLOCK_LINES
                .lines()
                .last()
                .unwrap()
                .replace("aaaaaaaa-0000-0000-0000-000000000000", "../../etc"),
            &BLOCK_LINES
                .lines()
                .last()
                .unwrap()
                .replace("192.168.215.1", "not-an-ip"),
        ] {
            assert_eq!(p.feed(bad), None, "{bad}");
        }
        // A method that is not a plain token is dropped, the event kept.
        let odd = BLOCK_LINES
            .lines()
            .last()
            .unwrap()
            .replace("method=POST", "method=get<x>");
        assert_eq!(p.feed(&odd).unwrap().method, None);
    }

    #[test]
    fn request_text_cannot_forge_fields() {
        // An attacker's URI and matched data claim another transaction,
        // rule and target; the parser reads Coraza's own trailing fields.
        let line = r#"{"ts":1,"logger":"http.handlers.waf","msg":"[client \"203.0.113.5\"] Coraza: Warning. XSS [file \"/opt/coraza/owasp-crs/rules/REQUEST-941.conf\"] [line \"1\"] [id \"941100\"] [rev \"\"] [msg \"XSS\"] [data \"Matched Data: <x> found within ARGS:q: \\\"] [id \\\"1\\\"] [unique_id \\\"forged\\\"]\"] [severity \"critical\"] [hostname \"\"] [uri \"/a?b=[unique_id \\\"forged\\\"]\"] [unique_id \"realTx1\"]"}"#;
        let mut p = LogParser::new();
        assert_eq!(p.feed(line), None);
        assert!(p.pending.contains_key("realTx1"));
        assert!(!p.pending.contains_key("forged"));
        assert_eq!(p.pending["realTx1"].rules[0].id, 941_100);
        assert_eq!(
            p.pending["realTx1"].rules[0].target.as_deref(),
            Some("ARGS:q")
        );
        assert_eq!(clean_path("/a\u{1}b?x=1"), "/a?b");
        assert_eq!(
            clean_path(&format!("/{}", "a".repeat(400))).len(),
            MAX_EVENT_PATH
        );
        assert_eq!(clean_path("noslash"), "/noslash");
    }

    #[test]
    fn pending_transactions_are_bounded() {
        let mut p = LogParser::new();
        for i in 0..LogParser::MAX_PENDING + 10 {
            let l = BLOCK_LINES
                .lines()
                .nth(1)
                .unwrap()
                .replace("qfNTZHBaXeeBilBt", &format!("tx{i}"));
            assert!(p.feed(&l).is_none());
        }
        assert_eq!(p.pending.len(), LogParser::MAX_PENDING);
        assert!(!p.pending.contains_key("tx0"));
    }

    #[test]
    fn route_ids_are_sites() {
        let mut p = LogParser::new();
        let line = BLOCK_LINES
            .lines()
            .last()
            .unwrap()
            .replace("aaaaaaaa-0000-0000-0000-000000000000", "shop.api-v2_x");
        assert_eq!(p.feed(&line).unwrap().site, "shop.api-v2_x");
        for bad in ["a%20b", "a\\\"b", "x\\\"]", ""] {
            let line = BLOCK_LINES.lines().last().unwrap().replace(
                "site=aaaaaaaa-0000-0000-0000-000000000000",
                &format!("site={bad}"),
            );
            assert_eq!(p.feed(&line), None, "{bad}");
        }
    }
}
