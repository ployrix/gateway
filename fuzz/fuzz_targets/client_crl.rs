//! The revocation lists of a client certificate rule: whatever is pasted
//! there, it is taken or refused with a message, twice the same way. The
//! first byte says whether the rest is the text itself or one list's DER,
//! which is wrapped, so that mutations reach the list and not its base64.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::client_cert::Policy;

const CA: &str = include_str!("../fixtures/client_ca.pem");

fn base64(der: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in der.chunks(3) {
        let n = c.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() { ABC[(n >> (18 - 6 * i)) as usize & 63].into() } else { '=' });
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((form, rest)) = data.split_first() else { return };
    let crl = if form & 1 == 0 {
        let Ok(s) = std::str::from_utf8(rest) else { return };
        s.to_owned()
    } else {
        format!("-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n", base64(rest))
    };
    let rule = serde_json::from_value(serde_json::json!({"ca": CA, "crl": crl})).expect("rule");
    let first = Policy::compile(&rule).map(drop);
    assert_eq!(first, Policy::compile(&rule).map(drop));
});
