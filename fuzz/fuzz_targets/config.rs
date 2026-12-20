//! Configuration documents: parsing and validation never panic, and a
//! valid document survives serialization unchanged and stays valid.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway_config::GatewayConfig;

fuzz_target!(|data: &[u8]| {
    let Ok(c) = GatewayConfig::from_json(data) else { return };
    if c.validate().is_err() {
        return;
    }
    let bytes = serde_json::to_vec(&c).expect("serialize");
    let again = GatewayConfig::from_json(&bytes).expect("reparse");
    assert_eq!(again, c);
    assert!(again.validate().is_ok());
});
