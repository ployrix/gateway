//! Ensures `gateway/schemas/gateway-config.schema.json` matches the live
//! `GatewayConfig` JSON Schema generated via `schemars`.
#![cfg(feature = "schema")]

use std::path::PathBuf;

#[test]
fn published_json_schema_matches_gateway_config() {
    let schema = schemars::schema_for!(ployrix_gateway_config::GatewayConfig);
    let expected = serde_json::to_string_pretty(&schema).expect("serialize schema") + "\n";
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/gateway-config.schema.json");
    if std::env::var_os("UPDATE_GATEWAY_SCHEMA").is_some() {
        std::fs::write(&path, &expected).expect("write schema file");
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing {}: {e} (run with UPDATE_GATEWAY_SCHEMA=1 to regenerate)",
            path.display()
        )
    });
    assert_eq!(
        on_disk, expected,
        "gateway/schemas/gateway-config.schema.json is out of sync with GatewayConfig; regenerate with UPDATE_GATEWAY_SCHEMA=1"
    );
}
