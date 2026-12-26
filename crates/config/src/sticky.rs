//! `upstreams[].sticky`: a visitor stays on one target by a cookie of the
//! gateway's own. See ADR G0017.

use crate::{GatewayConfig, Upstream};
use serde::{Deserialize, Serialize};

/// Longest `max_age_seconds`: a year.
pub const MAX_STICKY_AGE_SECONDS: u32 = 31_536_000;

/// Keeps a visitor on the target that answered first, while that target may
/// get requests. The first one is chosen by `balancing`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Sticky {
    /// The cookie's name; not one the application uses. Default: `gw_` and
    /// eight hex digits made of the upstream's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
    /// How long browsers keep it, from when a target was chosen
    /// (1-31536000). Default: until the browser is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<u32>,
}

impl crate::Validator {
    pub(crate) fn sticky(&mut self, p: &str, u: &Upstream) {
        let Some(s) = &u.sticky else { return };
        if let Some(c) = &s.cookie
            && !crate::api_gateway::header_name_ok(c)
        {
            self.err(
                format!("{p}.sticky.cookie"),
                "must be a cookie name of 1-64 characters (letters, digits, '-', '_', '.')",
            );
        }
        if s.max_age_seconds
            .is_some_and(|a| !(1..=MAX_STICKY_AGE_SECONDS).contains(&a))
        {
            self.err(
                format!("{p}.sticky.max_age_seconds"),
                format!("must be between 1 and {MAX_STICKY_AGE_SECONDS}"),
            );
        }
    }
}

/// Routes for which their upstream's `sticky` does nothing: TCP and UDP ones
/// carry no cookies, and behind the firewall it is the firewall that connects.
pub(crate) fn warnings(c: &GatewayConfig) -> impl Iterator<Item = crate::ConfigError> + '_ {
    let with_cookie = c.upstreams.iter().filter(|u| u.sticky.is_some());
    let with_cookie: std::collections::HashSet<&str> = with_cookie.map(|u| u.id.as_str()).collect();
    let with_cookie = std::rc::Rc::new(with_cookie);
    let sticky = move |id: &str| with_cookie.contains(id);
    let behind_waf = sticky.clone();
    let on_udp = sticky.clone();
    let tcp = c.tcp_routes.iter().enumerate();
    let tcp = tcp.filter(move |(_, r)| sticky(&r.upstream)).map(|(i, r)| {
        (
            format!("tcp_routes[{i}].upstream"),
            &r.upstream,
            "on a TCP route, which sees no cookies; use consistent_hash to keep clients on a target",
        )
    });
    let udp = c.udp_routes.iter().enumerate();
    let udp = udp.filter(move |(_, r)| on_udp(&r.upstream)).map(|(i, r)| {
        (
            format!("udp_routes[{i}].upstream"),
            &r.upstream,
            "on a UDP route, which sees no cookies; use consistent_hash to keep clients on a target",
        )
    });
    let waf = c.waf_routes().filter_map(move |(i, r, _)| match &r.action {
        crate::RouteAction::Forward { upstream, .. } if behind_waf(upstream) => Some((
            format!("routes[{i}].action.upstream"),
            upstream,
            "on a route behind the web application firewall, which connects to the application itself",
        )),
        _ => None,
    });
    tcp.chain(udp)
        .chain(waf)
        .map(|(path, id, why)| crate::ConfigError {
            path,
            message: format!("sticky of upstream '{id}' has no effect {why}"),
        })
}

#[cfg(test)]
mod tests {
    use crate::GatewayConfig;
    use serde_json::{Value, json};

    fn doc(sticky: Value) -> GatewayConfig {
        serde_json::from_value(json!({
            "version": 1,
            "listeners": [{"name": "raw", "address": "127.0.0.1:81", "protocol": "tcp"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:80"}], "sticky": sticky}],
            "tcp_routes": [{"id": "r", "tenant": "t", "listeners": ["raw"], "upstream": "u"}]
        }))
        .expect("parses")
    }

    #[test]
    fn a_route_behind_the_firewall_is_warned_about() {
        let c: GatewayConfig = serde_json::from_value(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:81", "protocol": "http"}],
            "waf": {"address": "127.0.0.1:18080"},
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:80"}], "sticky": {}}],
            "routes": [
                {"id": "a", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"], "waf": {"mode": "block"},
                 "action": {"type": "forward", "upstream": "u"}},
                {"id": "b", "tenant": "t", "listeners": ["web"], "hosts": ["b.test"], "waf": {"mode": "off"},
                 "action": {"type": "forward", "upstream": "u"}}]
        }))
        .expect("parses");
        let w: Vec<_> = super::warnings(&c).map(|w| w.path).collect();
        assert_eq!(w, ["routes[0].action.upstream"]);
    }

    #[test]
    fn the_cookie_and_its_age_are_checked() {
        let ok = doc(json!({}));
        ok.validate().expect("valid");
        assert_eq!(ok.warnings().len(), 1, "{:?}", ok.warnings());
        doc(json!({"cookie": "__Host-app_node", "max_age_seconds": 3600}))
            .validate()
            .expect("valid");
        for bad in [
            json!({"cookie": ""}),
            json!({"cookie": "a=b"}),
            json!({"cookie": "a;b"}),
            json!({"max_age_seconds": 0}),
            json!({"max_age_seconds": 31_536_001}),
        ] {
            assert!(doc(bad.clone()).validate().is_err(), "{bad}");
        }
    }
}
