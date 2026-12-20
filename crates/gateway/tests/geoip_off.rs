//! Without the `geoip` feature a document that uses it is refused with a
//! message that says why.
#![cfg(not(feature = "geoip"))]

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::json;

#[tokio::test]
async fn a_document_with_geoip_is_refused_when_built_without_it() {
    let up = upstream("a").await;
    let gw = Gateway::new(None);
    let err = gw
        .apply(config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "geoip": {"database": "/etc/country.mmdb"},
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                        "middlewares": {"countries": {"deny": ["IN"]}},
                        "action": {"type": "forward", "upstream": "u"}}]
        })))
        .await
        .expect_err("refused")
        .to_string();
    assert!(
        err.contains("geoip.database") && err.contains("without country filtering"),
        "{err}"
    );
}
