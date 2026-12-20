//! PROXY headers: never panics; a header's stated length fits the input
//! and the bound, and the header alone parses the same.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::proxy_protocol::{Parsed, parse};

fuzz_target!(|data: &[u8]| {
    if let Parsed::Header { len, source } = parse(data) {
        assert!(len <= data.len() && len <= 528, "{len}");
        assert_eq!(parse(&data[..len]), Parsed::Header { len, source });
    }
});
