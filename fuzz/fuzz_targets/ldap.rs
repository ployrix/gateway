//! LDAP sign-in: whatever a directory answers is read without a panic, and
//! no name a visitor types changes the search it is put into. First byte:
//! which of the two; for the second, the filter is the first line and the
//! name the rest.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::api_gateway::ldap::{filter_bytes, read_anything};
use ployrix_gateway_config::ldap::Filter;

/// The tags of an encoded filter in order, with how deep each lies: what
/// is asked, without the values.
fn shape(mut b: &[u8], depth: usize, out: &mut Vec<(usize, u8)>) {
    while let Some((&tag, rest)) = b.split_first() {
        let (&first, rest) = rest.split_first().expect("a length");
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let (digits, rest) = rest.split_at(usize::from(first & 0x7f));
            (digits.iter().fold(0, |n, d| n << 8 | usize::from(*d)), rest)
        };
        assert!(len <= rest.len(), "a length past the end");
        out.push((depth, tag));
        if tag & 0x20 != 0 {
            shape(&rest[..len], depth + 1, out);
        }
        b = &rest[len..];
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((which, rest)) = data.split_first() else {
        return;
    };
    if which & 1 == 0 {
        read_anything(rest);
        return;
    }
    let Ok(s) = std::str::from_utf8(rest) else {
        return;
    };
    let (filter, name) = s.split_once('\n').unwrap_or((s, "ali"));
    let Ok(f) = Filter::parse(filter, true) else {
        return;
    };
    let of = |name: &str| {
        let mut out = Vec::new();
        shape(&filter_bytes(&f, name, name), 0, &mut out);
        out
    };
    assert_eq!(of(name), of("ali"), "{filter:?} with {name:?}");
});
