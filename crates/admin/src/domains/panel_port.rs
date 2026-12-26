//! A port for HTTPS that is the admin panel's alone.
//!
//! Beside another web server the gateway is installed on ports of its own,
//! and a panel with a host name is at one such as 8443. Visitors of a site
//! come to port 443 and never to that one. A site put there would lead them
//! nowhere, so it waits until plain HTTP is on port 80, where a certificate
//! is asked for as well: then it brings a listener on port 443.

use super::{SYSTEM, address, list, on_port, strs};
use crate::topology;
use serde_json::Value;

/// What such a site waits for.
pub(super) const PLAIN_HTTP_FIRST: &str = "put plain HTTP on port 80 first";

/// Why a site cannot have HTTPS yet, if the panel's port is all there is.
pub(super) fn waits(doc: &Value) -> Option<String> {
    let (name, port) = only_the_panels(doc)?;
    Some(format!(
        "listener {name} (port {port}) is the panel's, and visitors of a site come to port 443 for HTTPS: {PLAIN_HTTP_FIRST}, and the site brings a listener for HTTPS beside it"
    ))
}

/// The panel's listener and its port, where that is all there is for HTTPS
/// and none for plain HTTP is on port 80 to put another beside.
pub(crate) fn only_the_panels(doc: &Value) -> Option<(&str, u16)> {
    if !on_port(doc, "http", 80).is_empty() {
        return None;
    }
    let mut all = list(doc, "listeners").filter(|l| l["protocol"] == "https");
    let first = the_panels(doc, all.next()?)?;
    all.all(|l| the_panels(doc, l).is_some()).then_some(first)
}

/// The name and port of a listener that only the panel is at, and to which
/// people come by that number: the panel's plain address sends them there.
/// Without that it is not known here which port a container or a router
/// leads to it, and it may be 443.
fn the_panels<'a>(doc: &'a Value, listener: &'a Value) -> Option<(&'a str, u16)> {
    let name = listener["name"].as_str()?;
    let port = address(listener)?.port();
    let mut here = list(doc, "routes").filter(|r| strs(&r["listeners"]).any(|l| l == name));
    let alone = here.all(|r| r["tenant"] == SYSTEM);
    let by_number = list(doc, "routes")
        .filter(|r| r["tenant"] == SYSTEM)
        .filter_map(topology::away)
        .any(|(to, _)| port_of(to) == Some(port));
    (port != 443 && alone && by_number).then_some((name, port))
}

/// The port that the URL of a page over HTTPS names.
fn port_of(url: &str) -> Option<u16> {
    let url: http::Uri = url.parse().ok()?;
    url.port_u16().filter(|_| url.scheme_str() == Some("https"))
}

#[cfg(test)]
mod tests {
    use super::super::{NewAcme, Plan, Request, plan};
    use super::*;
    use crate::migrate;
    use serde_json::json;

    /// An installation whose panel has a name, as the installer writes it.
    fn installed(web: u16, secure: u16) -> Value {
        let host = "admin.example.com";
        let to = format!("https://{host}:{secure}");
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": format!("0.0.0.0:{web}"), "protocol": "http"},
                {"name": "websecure", "address": format!("0.0.0.0:{secure}"), "protocol": "https"}],
            "upstreams": [{"id": "ployrix-admin-panel", "tenant": "system",
                           "targets": [{"address": "127.0.0.1:9443"}]}],
            "routes": [
                {"id": "ployrix-admin-panel-https", "tenant": "system", "listeners": ["web"],
                 "hosts": [host], "action": {"type": "respond", "status": 404},
                 "middlewares": {"redirect": {"to": to, "permanent": true, "status": 308}}},
                {"id": "ployrix-admin-panel", "tenant": "system", "listeners": ["websecure"],
                 "hosts": [host], "action": {"type": "forward", "upstream": "ployrix-admin-panel"}}],
            "acme": {"directory_url": "https://ca.test/directory", "agree_to_terms": true,
                     "storage_dir": "/var/lib/x",
                     "certificates": [{"name": "admin-panel", "hosts": [host]}]}})
    }

    fn with_a_site(doc: &Value) -> Result<Plan, String> {
        let site = json!({"domain": "shop.example", "https": true, "target": "10.0.0.5:3000",
                          "canonical": "none"});
        plan(doc, &serde_json::from_value::<Request>(site).unwrap())
    }

    /// The addresses of the listeners that the site's page is served on.
    fn served_at(doc: &Value) -> Vec<&str> {
        let route = |r: &&Value| r["id"] == "domain-shop-example";
        let route = list(doc, "routes").find(route).unwrap();
        let on = |l: &&Value| strs(&route["listeners"]).any(|name| l["name"] == name);
        (list(doc, "listeners").filter(on))
            .filter_map(|l| l["address"].as_str())
            .collect()
    }

    fn validates(doc: &Value) {
        let bytes = serde_json::to_vec(doc).unwrap();
        ployrix_gateway_config::GatewayConfig::from_json(&bytes).expect("valid");
    }

    #[test]
    fn a_site_waits_while_https_is_on_the_panels_port_alone() {
        let beside = installed(8080, 8443);
        validates(&beside);
        assert_eq!(only_the_panels(&beside), Some(("websecure", 8443)));
        let e = with_a_site(&beside).unwrap_err();
        for part in ["listener websecure (port 8443) is the panel's", "port 80"] {
            assert!(e.contains(part), "{e}");
        }
        // With plain HTTP where visitors come, one for HTTPS comes beside.
        let moved = with_a_site(&installed(80, 8443)).unwrap().document;
        validates(&moved);
        assert_eq!(served_at(&moved), ["0.0.0.0:8443", "0.0.0.0:443"]);
    }

    #[test]
    fn an_import_leaves_them_out_and_says_what_they_wait_for() {
        let import = |doc: &Value| {
            let request = migrate::Request {
                source: migrate::Source::Nginx,
                text: "server { listen 443 ssl; server_name shop.example;
                         location / { proxy_pass http://10.0.0.5:3000; } }
                       server { listen 80; server_name blog.example;
                         location / { proxy_pass http://10.0.0.6:3000; } }"
                    .into(),
                tenant: None,
                acme: Some(NewAcme {
                    agree_to_terms: true,
                    ..NewAcme::default()
                }),
            };
            migrate::plan(doc, &request).unwrap()
        };
        let waits = import(&installed(8080, 8443));
        validates(&waits.document);
        let report = waits.report["not_converted"].to_string();
        for part in [
            "HTTPS for shop.example",
            "needs a listener for HTTPS: ",
            "the panel's",
            "port 80",
        ] {
            assert!(report.contains(part), "{report}");
        }
        let routes = waits.document["routes"].to_string();
        assert!(routes.contains("blog.example") && !routes.contains("shop.example"));
        // No certificate is asked for that cannot be had.
        assert_eq!(waits.document["acme"], installed(8080, 8443)["acme"]);
        let after = import(&installed(80, 8443)).document;
        assert!(after["listeners"].to_string().contains("0.0.0.0:443"));
        assert!(after["routes"].to_string().contains("shop.example"));
    }

    #[test]
    fn a_port_that_visitors_may_be_led_to_is_one_for_sites() {
        let served = |doc: &Value| {
            assert_eq!(only_the_panels(doc), None);
            let doc = with_a_site(doc).unwrap().document;
            validates(&doc);
            served_at(&doc).join(" ")
        };
        // The panel is known without a number: something leads 443 here.
        let mut mapped = installed(8080, 8443);
        let to = &mut mapped["routes"][0]["middlewares"]["redirect"]["to"];
        *to = json!("https://admin.example.com");
        assert_eq!(served(&mapped), "0.0.0.0:8443");
        mapped["routes"][0]["action"] = json!({"type": "redirect_https"});
        mapped["routes"][0]["middlewares"] = json!({});
        assert_eq!(served(&mapped), "0.0.0.0:8443");
        // Port 443 is where they come, whoever else is there.
        assert_eq!(served(&installed(8080, 443)), "0.0.0.0:443");
        // Another listener, or a site that is there already, was put there
        // by somebody who knows.
        let mut other = installed(8080, 8443);
        let one = json!({"name": "own", "address": "0.0.0.0:9000", "protocol": "https"});
        other["listeners"].as_array_mut().unwrap().push(one);
        assert_eq!(served(&other), "0.0.0.0:8443 0.0.0.0:9000");
        let mut there = installed(8080, 8443);
        let site = json!({"id": "domain-shop-example", "tenant": "t", "listeners": ["websecure"],
                          "hosts": ["shop.example"], "action": {"type": "respond", "status": 204}});
        there["routes"].as_array_mut().unwrap().push(site);
        assert_eq!(served(&there), "0.0.0.0:8443");
    }
}
