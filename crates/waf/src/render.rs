//! The WAF's configuration: per site, the directives built from typed
//! settings only ([`directives`]), and the whole Caddy JSON document
//! ([`render`]) that the controlling process loads through Caddy's admin
//! API. Pure: no I/O.
//!
//! Per protected site the document has a route matched on the site header
//! the proxy in front sets (after removing any client value) **and** on the
//! connection coming from that proxy (`remote_ip`: the site header is a
//! selector, not a credential, so a client that reaches the WAF's port
//! directly must not pick a site), the `waf` handler with the site's
//! directives, and a reverse proxy to the site's upstreams that removes the
//! header again and passes the proxy's `X-Forwarded-*` headers through
//! unchanged (the hop is invisible to the application). A request naming no
//! protected site, or not from the proxy, gets 421; a blocked one gets 403
//! with the transaction id as its only detail.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{OUTBOUND_THRESHOLD, WafMode, WafProfile, WafSettings, image};

/// The header the proxy in front sets to name the site; the WAF routes on
/// it and removes it before proxying. Ployrix's name, and the gateway's
/// default.
pub const SITE_HEADER: &str = "X-Ployrix-Waf-Site";
/// The reporting rule: one log line per event, with the site, method and
/// blocking score. Fixed text, so sites with equal settings share one
/// engine.
pub const REPORT_RULE_ID: u32 = 9990;
/// Generated path-scoped exclusion rules are `EXCLUSION_ID_BASE + index`.
pub const EXCLUSION_ID_BASE: u32 = 10_000;
/// Longest site id (a Ployrix domain id or a gateway route id).
pub const MAX_SITE_ID: usize = 128;
/// Most hyphens in a site header name: every spelling with `_` for some of
/// them is removed from requests too, and there are 2^hyphens of them.
pub const MAX_SITE_HEADER_HYPHENS: usize = 5;

/// How the WAF's own admin API listens after a load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminListen {
    /// The socket in the container ([`image::ADMIN_SOCKET`], mode 0600):
    /// the WAF and the controlling process run under the same uid.
    Unix,
    /// The socket in the container, mode 0660, and the log 0640: the WAF
    /// runs under its own uid and shares a group with the controlling
    /// process (the standalone gateway's Compose file and unit), so a
    /// compromised WAF cannot write the controller's files.
    UnixGroup,
    /// Development only: [`image::DEV_ADMIN_PORT`], answering only requests
    /// for `127.0.0.1:<port>` (`boot-tcp.json`).
    DevTcp,
}

impl AdminListen {
    fn json(self) -> Value {
        match self {
            AdminListen::Unix => json!({
                "listen": format!("unix/{}|0600", image::ADMIN_SOCKET),
                "config": { "persist": false },
            }),
            AdminListen::UnixGroup => json!({
                "listen": format!("unix/{}|0660", image::ADMIN_SOCKET),
                "config": { "persist": false },
            }),
            AdminListen::DevTcp => json!({
                "listen": format!("0.0.0.0:{}", image::DEV_ADMIN_PORT),
                "origins": [format!("127.0.0.1:{}", image::DEV_ADMIN_PORT)],
                "config": { "persist": false },
            }),
        }
    }
}

/// Where the WAF listens and whom it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderConfig {
    /// `<address>:8080` inside the container.
    pub sites_listen: String,
    /// `<address>:8081`, the health listener the proxy in front checks.
    pub health_listen: String,
    /// The proxy in front (addresses or CIDR ranges): the only peers whose
    /// requests reach a site, and whose `X-Real-IP` names the client. At
    /// least one; the renderer refuses an empty list.
    pub trusted_proxies: Vec<String>,
    pub admin: AdminListen,
    /// The site header ([`SITE_HEADER`] unless configured otherwise).
    pub site_header: String,
}

/// One protected site.
#[derive(Debug, Clone, Copy)]
pub struct Site<'a> {
    /// The value of the site header: `[A-Za-z0-9._-]{1,128}`.
    pub id: &'a str,
    /// For error messages (a host name, `route 'blog'`).
    pub label: &'a str,
    /// `host:port` or `[v6]:port` the WAF proxies to.
    pub upstreams: &'a [String],
    pub settings: &'a WafSettings,
}

/// A site or setting that cannot be rendered; nothing was produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderError(pub String);

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RenderError {}

/// A site id: `[A-Za-z0-9._-]{1,128}` (no space, quote or `%`, so it cannot
/// leave the reporting rule's message or a header value).
pub fn valid_site_id(id: &str) -> bool {
    (1..=MAX_SITE_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A site header name: `x-` then letters, digits and single hyphens, at
/// most 64 characters and [`MAX_SITE_HEADER_HYPHENS`] hyphens. Starting
/// with `x-` keeps it clear of every standard and hop-by-hop header.
pub fn validate_site_header(name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    let ok = (3..=64).contains(&name.len())
        && lower.starts_with("x-")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name.bytes().filter(|b| *b == b'-').count() <= MAX_SITE_HEADER_HYPHENS;
    if !ok {
        return Err(format!(
            "must start with 'x-' and have only letters, digits and single '-' (at most {MAX_SITE_HEADER_HYPHENS}), 64 characters at most"
        ));
    }
    if is_forwarding_header(&lower) {
        return Err(
            "must not be a forwarding, client-address or identity header (the gateway and applications rely on those)"
                .into(),
        );
    }
    Ok(())
}

/// Headers besides `X-Forwarded-*` that carry the client's address, host
/// or URL between proxies, or an identity or credential an application
/// trusts (lowercase, `-` spelling). A site header with such a name would
/// replace the value with a route id, and the WAF would then delete it.
const RESERVED_SITE_HEADERS: [&str; 15] = [
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-true-client-ip",
    "x-original-forwarded-for",
    "x-original-host",
    "x-original-url",
    "x-rewrite-url",
    "x-api-key",
    "x-consumer-id",
    "x-consumer-username",
    "x-authenticated-userid",
    "x-user",
    "x-user-id",
    "x-user-email",
];

/// Whether `lower` (a lowercase header name, `_` read as `-`) is an
/// `X-Forwarded-*` header or another one in [`RESERVED_SITE_HEADERS`].
fn is_forwarding_header(lower: &str) -> bool {
    let name = lower.replace('_', "-");
    name.starts_with("x-forwarded-") || RESERVED_SITE_HEADERS.contains(&name.as_str())
}

/// Whether `name` is `header` once `_` is read as `-` (case ignored): the
/// spellings an underscore-folding upstream reads as the site header.
pub fn is_site_header_spelling(name: &str, header: &str) -> bool {
    name.len() == header.len()
        && name.bytes().zip(header.bytes()).all(|(a, b)| {
            a.eq_ignore_ascii_case(&b) || (matches!(a, b'_' | b'-') && matches!(b, b'_' | b'-'))
        })
}

/// A trusted proxy range for Caddy: an IP address, optionally `/bits`.
fn valid_range(r: &str) -> bool {
    let (ip, bits) = match r.split_once('/') {
        Some((ip, bits)) => (ip, Some(bits)),
        None => (r, None),
    };
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    bits.is_none_or(|b| !b.is_empty() && b.len() <= 3 && b.parse::<u8>().is_ok_and(|b| b <= max))
}

/// Every spelling of `name` with some of its hyphens written as `_`
/// (`x_ployrix-waf-site` …), lowercase, without `name` itself. CGI,
/// FastCGI, WSGI and nginx with `underscores_in_headers` read them as the
/// real header, so the proxy in front removes them all.
pub fn underscore_spellings(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    let hyphens: Vec<usize> = lower
        .bytes()
        .enumerate()
        .filter(|(_, b)| *b == b'-')
        .map(|(i, _)| i)
        .take(MAX_SITE_HEADER_HYPHENS)
        .collect();
    let mut out = Vec::new();
    for mask in 1u32..(1 << hyphens.len()) {
        let mut b = lower.clone().into_bytes();
        for (bit, at) in hyphens.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                b[*at] = b'_';
            }
        }
        out.push(String::from_utf8(b).unwrap_or_default());
    }
    out
}

/// A dial address for Caddy: `host:port` or `[v6]:port`, with a host of
/// letters, digits, `.`, `-`, `_` (and `:` inside brackets).
pub fn validate_dial(d: &str) -> Result<(), String> {
    let (host, port) = d
        .rsplit_once(':')
        .ok_or_else(|| format!("upstream {d:?} has no port"))?;
    let host_ok = if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        v6.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    if !host_ok || port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(format!("upstream {d:?}"));
    }
    Ok(())
}

/// The directives of one site, built from typed values only, and the rule
/// ids of exclusions skipped because the pinned CRS has no such rule (or
/// the stored exclusion no longer passes validation).
pub fn directives(s: &WafSettings, site_header: &str) -> (String, Vec<u32>) {
    use std::fmt::Write as _;
    let mut d = String::with_capacity(1024);
    let mut skipped = Vec::new();
    let engine = if s.mode == WafMode::Block {
        "On"
    } else {
        "DetectionOnly"
    };
    let _ = writeln!(d, "Include {}/base.conf", image::ETC_DIR);
    let _ = writeln!(d, "SecRuleEngine {engine}");
    let _ = writeln!(
        d,
        "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={}\"",
        s.paranoia.clamp(1, 4)
    );
    let _ = writeln!(
        d,
        "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.detection_paranoia_level={}\"",
        s.detection_level().clamp(s.paranoia.clamp(1, 4), 4)
    );
    let _ = writeln!(
        d,
        "SecAction \"id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold={},setvar:tx.outbound_anomaly_score_threshold={OUTBOUND_THRESHOLD}\"",
        s.inbound_threshold.clamp(1, 100)
    );
    let usable: Vec<_> = s
        .exclusions
        .iter()
        .filter(|e| {
            let ok = crate::crs::message(e.rule_id).is_some()
                && crate::validate_exclusion_shape(
                    e.rule_id,
                    e.path_prefix.as_deref(),
                    e.target.as_ref(),
                )
                .is_ok();
            if !ok {
                skipped.push(e.rule_id);
            }
            ok
        })
        .collect();
    for (i, e) in usable.iter().enumerate() {
        let Some(path) = &e.path_prefix else { continue };
        // Paths are [A-Za-z0-9._~/-]; only `.` means something in a regex.
        let rx = path.replace('.', "\\.");
        let ctl = match &e.target {
            Some(t) => format!(
                "ctl:ruleRemoveTargetById={};{}:{}",
                e.rule_id,
                t.collection.variable(),
                t.name
            ),
            None => format!("ctl:ruleRemoveById={}", e.rule_id),
        };
        let _ = writeln!(
            d,
            "SecRule REQUEST_FILENAME \"@rx ^{rx}(?:/|$)\" \"id:{},phase:1,pass,nolog,{ctl}\"",
            EXCLUSION_ID_BASE + u32::try_from(i).unwrap_or(0)
        );
    }
    if s.profile == WafProfile::Wordpress {
        let dir = image::ETC_DIR;
        let _ = writeln!(
            d,
            "Include {dir}/plugins/wordpress-rule-exclusions-config.conf"
        );
        let _ = writeln!(
            d,
            "Include {dir}/plugins/wordpress-rule-exclusions-before.conf"
        );
    }
    let _ = writeln!(d, "Include {}/*.conf", image::CRS_RULES);
    for e in usable.iter().filter(|e| e.path_prefix.is_none()) {
        match &e.target {
            Some(t) => {
                let _ = writeln!(
                    d,
                    "SecRuleUpdateTargetById {} \"!{}:{}\"",
                    e.rule_id,
                    t.collection.variable(),
                    t.name
                );
            }
            None => {
                let _ = writeln!(d, "SecRuleRemoveById {}", e.rule_id);
            }
        }
    }
    // The header name passed validate_site_header (letters, digits, '-').
    let header = site_header.to_ascii_lowercase();
    let _ = writeln!(
        d,
        "SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE \"@ge %{{tx.inbound_anomaly_score_threshold}}\" \"id:{REPORT_RULE_ID},phase:5,pass,log,noauditlog,msg:'ployrix-waf site=%{{REQUEST_HEADERS.{header}}} method=%{{REQUEST_METHOD}} score=%{{tx.blocking_inbound_anomaly_score}}'\""
    );
    (d, skipped)
}

/// The WAF's whole configuration for `sites` (those with the mode on).
/// Also returns, per site id, the rule ids of exclusions skipped.
pub fn render(
    sites: &[Site<'_>],
    cfg: &RenderConfig,
) -> Result<(Value, BTreeMap<String, Vec<u32>>), RenderError> {
    validate_site_header(&cfg.site_header)
        .map_err(|m| RenderError(format!("site header {:?} {m}", cfg.site_header)))?;
    // Without a trusted peer every client that reaches the port could pick
    // a site by its header (and skip everything the gateway checks).
    if cfg.trusted_proxies.is_empty() {
        return Err(RenderError(
            "no trusted proxy: the WAF must serve sites only to the gateway in front of it".into(),
        ));
    }
    if let Some(r) = cfg.trusted_proxies.iter().find(|r| !valid_range(r)) {
        return Err(RenderError(format!("trusted proxy {r:?}")));
    }
    let header = cfg.site_header.as_str();
    let mut site_routes = Vec::new();
    let mut skipped = BTreeMap::new();
    for s in sites.iter().filter(|s| s.settings.is_on()) {
        if !valid_site_id(s.id) {
            return Err(RenderError(format!("{}: site id {:?}", s.label, s.id)));
        }
        crate::validate_waf(s.settings).map_err(|e| RenderError(format!("{}: {e}", s.label)))?;
        if s.upstreams.is_empty() {
            return Err(RenderError(format!("{}: no upstream", s.label)));
        }
        let mut dials = Vec::with_capacity(s.upstreams.len());
        for u in s.upstreams {
            validate_dial(u).map_err(|e| RenderError(format!("{}: {e}", s.label)))?;
            dials.push(json!({ "dial": u }));
        }
        let (directives, gone) = directives(s.settings, &cfg.site_header);
        if !gone.is_empty() {
            skipped.insert(s.id.to_owned(), gone);
        }
        site_routes.push(json!({
            "match": [{
                "header": { header: [s.id] },
                "remote_ip": { "ranges": cfg.trusted_proxies },
            }],
            "terminal": true,
            "handle": [
                { "handler": "waf", "directives": directives },
                {
                    "handler": "reverse_proxy",
                    "upstreams": dials,
                    "headers": { "request": {
                        "delete": [header],
                        // The proxy in front set these for the client; the
                        // hop would otherwise add itself to X-Forwarded-For.
                        "set": {
                            "X-Forwarded-For": ["{http.request.header.X-Forwarded-For}"],
                            "X-Forwarded-Proto": ["{http.request.header.X-Forwarded-Proto}"],
                            "X-Forwarded-Host": ["{http.request.header.X-Forwarded-Host}"],
                        },
                    } },
                },
            ],
        }));
    }
    // A request without the header, naming no protected site, or not from
    // the proxy in front.
    site_routes.push(json!({
        "handle": [{
            "handler": "static_response",
            "status_code": 421,
            "headers": { "Content-Type": ["text/plain; charset=utf-8"] },
            "body": "Misdirected Request\n",
        }],
    }));
    let doc = json!({
        "admin": cfg.admin.json(),
        "logging": logging_for(cfg.admin),
        "apps": { "http": { "servers": {
            "sites": {
                "listen": [cfg.sites_listen],
                "automatic_https": { "disable": true },
                "trusted_proxies": { "source": "static", "ranges": cfg.trusted_proxies },
                // The proxy in front always rewrites X-Real-IP to the client
                // it decided on (a single address); X-Forwarded-For may
                // carry a chain it trusted.
                "client_ip_headers": ["X-Real-IP"],
                "trusted_proxies_strict": 1,
                "routes": site_routes,
                "errors": { "routes": [{
                    "match": [{ "expression": "{http.error.status_code} == 403" }],
                    "handle": [{
                        "handler": "static_response",
                        "status_code": 403,
                        "headers": { "Content-Type": ["text/plain; charset=utf-8"], "Cache-Control": ["no-store"] },
                        "body": "Blocked by the web application firewall.\nReference: {http.transaction_id}\n",
                    }],
                }] },
            },
            "health": {
                "listen": [cfg.health_listen],
                "automatic_https": { "disable": true },
                "routes": [{ "handle": [{ "handler": "static_response", "status_code": 200, "body": "ok" }] }],
            },
        } } },
    });
    Ok((doc, skipped))
}

/// The log writer, the same as in `boot.json`, so a load never moves it.
pub fn logging() -> Value {
    logging_for(AdminListen::Unix)
}

/// [`logging`] with the log's mode for `admin`: group-readable (0640) when
/// the controlling process reads it through a shared group.
pub fn logging_for(admin: AdminListen) -> Value {
    let mode = match admin {
        AdminListen::UnixGroup => "0640",
        AdminListen::Unix | AdminListen::DevTcp => "0600",
    };
    json!({ "logs": { "default": {
        "level": "INFO",
        "encoder": { "format": "json" },
        "writer": {
            "output": "file",
            "filename": image::LOG_FILE,
            "roll_size_mb": 16,
            "roll_keep": 2,
            "mode": mode,
        },
    } } })
}

/// Whether a configuration read back from the WAF has its sites server: a
/// WAF that restarted has only `boot.json`.
pub fn is_loaded(doc: &Value) -> bool {
    doc.pointer("/apps/http/servers/sites").is_some()
}

/// Caddy's `{"error": "..."}`, shortened; never more than 500 characters
/// and no control characters.
pub fn error_text(body: &[u8]) -> String {
    let text = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    text.chars().filter(|c| !c.is_control()).take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WafCollection, WafExclusion, WafTarget};
    use uuid::Uuid;

    fn cfg() -> RenderConfig {
        RenderConfig {
            sites_listen: "172.31.253.3:8080".into(),
            health_listen: "172.31.253.3:8081".into(),
            trusted_proxies: vec!["172.31.253.2".into()],
            admin: AdminListen::Unix,
            site_header: SITE_HEADER.into(),
        }
    }

    fn excl(
        i: u128,
        rule_id: u32,
        path: Option<&str>,
        target: Option<(WafCollection, &str)>,
    ) -> WafExclusion {
        WafExclusion {
            id: Uuid::from_u128(i),
            rule_id,
            path_prefix: path.map(str::to_owned),
            target: target.map(|(collection, name)| WafTarget {
                collection,
                name: name.to_owned(),
            }),
            comment: "never rendered \" ; SecRuleEngine Off".into(),
            created_at: "2026-12-06T10:00:00Z".into(),
            created_by: None,
        }
    }

    fn block() -> WafSettings {
        WafSettings {
            mode: WafMode::Block,
            ..WafSettings::default()
        }
    }

    /// Every directive line matches one strict pattern: no user text can
    /// appear outside the checked slots.
    fn assert_lines_are_strict(d: &str) {
        for line in d.lines() {
            let ok = line == "Include /etc/ployrix-waf/base.conf"
                || line == "SecRuleEngine On"
                || line == "SecRuleEngine DetectionOnly"
                || line == "Include /opt/coraza/owasp-crs/rules/*.conf"
                || line == "Include /etc/ployrix-waf/plugins/wordpress-rule-exclusions-config.conf"
                || line == "Include /etc/ployrix-waf/plugins/wordpress-rule-exclusions-before.conf"
                || strict(
                    line,
                    "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=",
                    "\"",
                    |m| matches!(m, "1" | "2" | "3" | "4"),
                )
                || strict(
                    line,
                    "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.detection_paranoia_level=",
                    "\"",
                    |m| matches!(m, "1" | "2" | "3" | "4"),
                )
                || strict(
                    line,
                    "SecAction \"id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=",
                    ",setvar:tx.outbound_anomaly_score_threshold=4\"",
                    digits,
                )
                || strict(line, "SecRuleRemoveById ", "", digits)
                || line.starts_with("SecRuleUpdateTargetById ") && {
                    let rest = &line["SecRuleUpdateTargetById ".len()..];
                    let (id, t) = rest.split_once(" \"!").unwrap();
                    digits(id) && t.ends_with('"') && target_ok(&t[..t.len() - 1])
                }
                || line.starts_with("SecRule REQUEST_FILENAME \"@rx ^") && {
                    let rest = &line["SecRule REQUEST_FILENAME \"@rx ^".len()..];
                    let (path, rest) = rest.split_once("(?:/|$)\" \"id:").unwrap();
                    let (id, ctl) = rest.split_once(",phase:1,pass,nolog,").unwrap();
                    path.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/-_~.\\".contains(&b))
                        && digits(id)
                        && (strict(ctl, "ctl:ruleRemoveById=", "\"", digits)
                            || ctl
                                .strip_prefix("ctl:ruleRemoveTargetById=")
                                .is_some_and(|c| {
                                    let (id, t) = c.split_once(';').unwrap();
                                    digits(id) && c.ends_with('"') && target_ok(&t[..t.len() - 1])
                                }))
                }
                || line
                    == "SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE \"@ge %{tx.inbound_anomaly_score_threshold}\" \"id:9990,phase:5,pass,log,noauditlog,msg:'ployrix-waf site=%{REQUEST_HEADERS.x-ployrix-waf-site} method=%{REQUEST_METHOD} score=%{tx.blocking_inbound_anomaly_score}'\"";
            assert!(ok, "unexpected directive line: {line}");
        }
    }

    fn strict(line: &str, prefix: &str, suffix: &str, slot: impl Fn(&str) -> bool) -> bool {
        line.strip_prefix(prefix)
            .and_then(|r| r.strip_suffix(suffix))
            .is_some_and(slot)
    }

    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    fn target_ok(t: &str) -> bool {
        let (var, name) = t.split_once(':').unwrap();
        WafCollection::from_variable(var).is_some() && crate::validate_target_name(name).is_ok()
    }

    #[test]
    fn directives_for_each_mode_and_exclusion_kind() {
        let (d, skipped) = directives(&block(), SITE_HEADER);
        assert!(skipped.is_empty());
        assert_lines_are_strict(&d);
        assert!(d.contains("SecRuleEngine On\n"));
        assert!(d.contains("blocking_paranoia_level=1\""));
        assert!(d.contains("inbound_anomaly_score_threshold=5,"));
        assert!(!d.contains("wordpress"));
        assert!(
            d.trim_end()
                .ends_with("score=%{tx.blocking_inbound_anomaly_score}'\"")
        );

        let s = WafSettings {
            mode: WafMode::Detect,
            paranoia: 2,
            detection_paranoia: Some(3),
            inbound_threshold: 10,
            profile: WafProfile::Wordpress,
            fail_open: false,
            exclusions: vec![
                excl(1, 942_100, None, None),
                excl(2, 942_100, None, Some((WafCollection::Args, "q"))),
                excl(3, 920_350, Some("/api"), None),
                excl(
                    4,
                    941_100,
                    Some("/wp-admin/x.php"),
                    Some((WafCollection::RequestHeaders, "user-agent")),
                ),
                // Gone after a CRS upgrade: skipped, reported.
                excl(5, 942_999, None, None),
            ],
        };
        let (d, skipped) = directives(&s, SITE_HEADER);
        assert_eq!(skipped, vec![942_999]);
        assert_lines_are_strict(&d);
        assert!(d.contains("SecRuleEngine DetectionOnly\n"));
        assert!(d.contains("blocking_paranoia_level=2\""));
        assert!(d.contains("detection_paranoia_level=3\""));
        assert!(d.contains("SecRuleRemoveById 942100\n"));
        assert!(d.contains("SecRuleUpdateTargetById 942100 \"!ARGS:q\"\n"));
        assert!(d.contains("SecRule REQUEST_FILENAME \"@rx ^/api(?:/|$)\" \"id:10002,phase:1,pass,nolog,ctl:ruleRemoveById=920350\"\n"));
        assert!(d.contains("SecRule REQUEST_FILENAME \"@rx ^/wp-admin/x\\.php(?:/|$)\" \"id:10003,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941100;REQUEST_HEADERS:user-agent\"\n"));
        assert!(!d.contains("942999"));
        // Comments never reach the engine.
        assert!(!d.contains("never rendered"));
        // Profile before the CRS rules, global exclusions after them.
        let crs = d.find("owasp-crs/rules").unwrap();
        assert!(d.find("wordpress-rule-exclusions-before").unwrap() < crs);
        assert!(d.find("ctl:ruleRemoveById=920350").unwrap() < crs);
        assert!(d.find("SecRuleRemoveById 942100").unwrap() > crs);
    }

    #[test]
    fn renders_only_sites_with_the_mode_on() {
        let on = block();
        let off = WafSettings::default();
        let up = vec!["app-1:8080".to_owned(), "[2001:db8::1]:80".to_owned()];
        let sites = [
            Site {
                id: "blog",
                label: "route 'blog'",
                upstreams: &up,
                settings: &on,
            },
            Site {
                id: "off",
                label: "route 'off'",
                upstreams: &up,
                settings: &off,
            },
        ];
        let (doc, skipped) = render(&sites, &cfg()).unwrap();
        assert!(skipped.is_empty());
        let s = &doc["apps"]["http"]["servers"]["sites"];
        let r = s["routes"].as_array().unwrap();
        assert_eq!(r.len(), 2, "one site and the default route");
        assert_eq!(r[0]["match"][0]["header"][SITE_HEADER][0], "blog");
        assert_eq!(
            r[0]["match"][0]["remote_ip"]["ranges"],
            json!(["172.31.253.2"]),
            "only the proxy in front reaches a site"
        );
        assert!(r[1].get("match").is_none(), "everything else: 421");
        let set = &r[0]["handle"][1]["headers"]["request"]["set"];
        for h in ["X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"] {
            assert_eq!(set[h][0], format!("{{http.request.header.{h}}}"), "{h}");
        }
        assert_eq!(s["client_ip_headers"], json!(["X-Real-IP"]));
        assert_eq!(r[0]["handle"][1]["upstreams"][0]["dial"], "app-1:8080");
        assert_eq!(
            r[0]["handle"][1]["upstreams"][1]["dial"],
            "[2001:db8::1]:80"
        );
        assert_eq!(
            r[0]["handle"][1]["headers"]["request"]["delete"][0],
            SITE_HEADER
        );
        assert_eq!(r[1]["handle"][0]["status_code"], 421);
        assert_eq!(s["trusted_proxies"]["ranges"][0], "172.31.253.2");
        assert_eq!(s["trusted_proxies_strict"], 1);
        assert_eq!(
            doc["admin"]["listen"],
            "unix//run/ployrix-waf/admin.sock|0600"
        );
        assert_eq!(doc["admin"]["config"]["persist"], false);
        assert!(is_loaded(&doc));
        assert!(!is_loaded(&json!({"admin": {}})));
        let page = s["errors"]["routes"][0]["handle"][0]["body"]
            .as_str()
            .unwrap();
        assert!(page.contains("{http.transaction_id}") && !page.contains("rule"));
        let dev = RenderConfig {
            admin: AdminListen::DevTcp,
            ..cfg()
        };
        assert_eq!(
            render(&[], &dev).unwrap().0["admin"]["listen"],
            "0.0.0.0:2019"
        );
    }

    #[test]
    fn a_custom_site_header_is_used_everywhere() {
        let on = block();
        let up = vec!["app:80".to_owned()];
        let c = RenderConfig {
            site_header: "X-Edge-Site".into(),
            ..cfg()
        };
        let (doc, _) = render(
            &[Site {
                id: "a",
                label: "a",
                upstreams: &up,
                settings: &on,
            }],
            &c,
        )
        .unwrap();
        let r = &doc["apps"]["http"]["servers"]["sites"]["routes"][0];
        assert_eq!(r["match"][0]["header"]["X-Edge-Site"][0], "a");
        assert_eq!(
            r["handle"][1]["headers"]["request"]["delete"][0],
            "X-Edge-Site"
        );
        let d = r["handle"][0]["directives"].as_str().unwrap();
        assert!(d.contains("site=%{REQUEST_HEADERS.x-edge-site}"), "{d}");
    }

    #[test]
    fn hostile_input_is_refused() {
        let on = block();
        for bad in [
            "x", "x:0", "x y:80", "x:80/p", ":80", "x\":80", "[::1:80", "[zz]:80", "a;b:80",
        ] {
            let up = vec![bad.to_owned()];
            let site = [Site {
                id: "a",
                label: "a",
                upstreams: &up,
                settings: &on,
            }];
            assert!(render(&site, &cfg()).is_err(), "{bad}");
        }
        let up = vec!["app:80".to_owned()];
        for id in ["", "a b", "a\"b", "a%b", "a}b", &"a".repeat(129)] {
            let site = [Site {
                id,
                label: "a",
                upstreams: &up,
                settings: &on,
            }];
            assert!(render(&site, &cfg()).is_err(), "{id}");
        }
        let site = [Site {
            id: "a",
            label: "a",
            upstreams: &[],
            settings: &on,
        }];
        assert!(render(&site, &cfg()).is_err());
        let mut bad = block();
        bad.paranoia = 9;
        let site = [Site {
            id: "a",
            label: "a",
            upstreams: &up,
            settings: &bad,
        }];
        assert!(render(&site, &cfg()).is_err());
        for h in [
            "Host",
            "X-",
            "x--a",
            "x-a-",
            "x-a_b",
            "x-a b",
            "x-a-b-c-d-e-f-g",
            "Forwarded",
        ] {
            assert!(validate_site_header(h).is_err(), "{h}");
            let c = RenderConfig {
                site_header: h.into(),
                ..cfg()
            };
            assert!(render(&[], &c).is_err(), "{h}");
        }
        assert!(validate_site_header(SITE_HEADER).is_ok());
    }

    #[test]
    fn sites_are_served_only_to_trusted_proxies() {
        let on = block();
        let up = vec!["app:80".to_owned()];
        let sites = [
            Site {
                id: "a",
                label: "a",
                upstreams: &up,
                settings: &on,
            },
            Site {
                id: "b",
                label: "b",
                upstreams: &up,
                settings: &on,
            },
        ];
        let c = RenderConfig {
            trusted_proxies: vec!["127.0.0.1/32".into(), "::1".into()],
            ..cfg()
        };
        let (doc, _) = render(&sites, &c).unwrap();
        let routes = doc["apps"]["http"]["servers"]["sites"]["routes"]
            .as_array()
            .unwrap();
        let (site_routes, rest) = routes.split_at(2);
        for r in site_routes {
            assert_eq!(
                r["match"][0]["remote_ip"]["ranges"],
                json!(["127.0.0.1/32", "::1"]),
                "{r}"
            );
        }
        assert_eq!(rest[0]["handle"][0]["status_code"], 421);
        // No trusted proxy, or a range Caddy cannot read: nothing rendered.
        for bad in [
            vec![],
            vec!["".to_owned()],
            vec!["10.0.0.0/33".to_owned()],
            vec!["x".to_owned()],
            vec!["::1/129".to_owned()],
        ] {
            let c = RenderConfig {
                trusted_proxies: bad.clone(),
                ..cfg()
            };
            assert!(render(&sites, &c).is_err(), "{bad:?}");
            assert!(render(&[], &c).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_shared_group_socket_and_log() {
        let c = RenderConfig {
            admin: AdminListen::UnixGroup,
            ..cfg()
        };
        let (doc, _) = render(&[], &c).unwrap();
        assert_eq!(
            doc["admin"]["listen"],
            "unix//run/ployrix-waf/admin.sock|0660"
        );
        assert_eq!(doc["logging"]["logs"]["default"]["writer"]["mode"], "0640");
        assert_eq!(logging()["logs"]["default"]["writer"]["mode"], "0600");
    }

    #[test]
    fn forwarding_and_identity_headers_are_no_site_header() {
        for h in [
            "X-Forwarded-For",
            "x-forwarded-proto",
            "X-Forwarded-Host",
            "x-forwarded-port",
            "X-Real-IP",
            "x-real-ip",
            "X-Client-IP",
            "X-Api-Key",
            "X-Consumer-Id",
        ] {
            assert!(validate_site_header(h).is_err(), "{h}");
        }
        for h in ["X-Edge-Site", "x-site", "X-Forwarded"] {
            assert!(validate_site_header(h).is_ok(), "{h}");
        }
        assert!(is_site_header_spelling("X_Ployrix-WAF_site", SITE_HEADER));
        assert!(!is_site_header_spelling("X-Ployrix-Waf-Sites", SITE_HEADER));
    }

    #[test]
    fn underscore_spellings_cover_every_mix() {
        let v = underscore_spellings(SITE_HEADER);
        assert_eq!(v.len(), 7);
        assert!(v.contains(&"x_ployrix_waf_site".to_owned()));
        assert!(v.contains(&"x-ployrix_waf-site".to_owned()));
        assert!(!v.contains(&"x-ployrix-waf-site".to_owned()));
        assert!(underscore_spellings("x-a-b-c-d-e").len() == 31);
    }

    #[test]
    fn error_texts_are_short_and_plain() {
        assert_eq!(error_text(br#"{"error":"bad\nthing"}"#), "badthing");
        assert_eq!(error_text(&[b'a'; 900]).len(), 500);
    }
}
