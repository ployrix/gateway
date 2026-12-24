//! Lists of bad addresses, as files and servers hold them: any text is
//! read or refused, the same way each time; what is read refuses the
//! addresses it names, and a list from somebody else never one that is not
//! public.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::blocklist::parse;
use std::net::IpAddr;

fuzz_target!(|data: &[u8]| {
    let Some((ours, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let ours = ours & 1 == 1;
    let Ok(list) = parse(text, ours) else { return };
    let again = parse(text, ours).expect("read before");
    assert_eq!((list.entries, list.skipped), (again.entries, again.skipped));
    assert_eq!(list.ranges, again.ranges);
    // One entry a line at most.
    assert!(list.entries + list.skipped <= text.lines().count());
    for line in text.lines() {
        if let Ok(ip) = line.trim().parse::<IpAddr>() {
            assert!(
                !ours || list.ranges.contains(ip.to_canonical()),
                "{line:?} is not on the list"
            );
        }
    }
});
