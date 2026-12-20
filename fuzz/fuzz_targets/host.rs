//! Host normalization: never panics, and a normalized host normalizes to
//! itself (no second reading of the same name).
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::host::normalize;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(h) = normalize(s) {
        assert_eq!(normalize(&h).as_deref(), Ok(h.as_str()), "{s:?}");
        assert!(!h.bytes().any(|b| b.is_ascii_uppercase()), "{s:?}");
    }
});
