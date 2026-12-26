//! DNS-01 providers: the Route 53 XML reader never panics and never
//! returns more than it was given; a value escaped for Route 53 reads back
//! unchanged; zone candidates are suffixes of the name, the relative name
//! put back together gives the name, and percent-encoding leaves only
//! characters that are safe in a path. An answer to a DNS UPDATE that nobody
//! signed is never taken for a yes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::dns_provider::fuzzing as f;

fuzz_target!(|data: &[u8]| {
    f::update_answer(data);
    let Ok(s) = std::str::from_utf8(data) else { return };
    for tag in ["Id", "Name", "Value", "ResourceRecordSet", "Code", "Message"] {
        let found = f::route53_elements(s, tag);
        assert!(found.len() <= 1_000);
        assert!(found.iter().map(String::len).sum::<usize>() <= s.len());
    }
    assert_eq!(f::route53_round_trip(s), s);
    // Names the providers are never given are refused before them.
    let Some(name) = f::name(s) else {
        return;
    };
    assert!(!name.is_empty() && name.split('.').all(|l| !l.is_empty() && l != "@"));
    for zone in f::zones(&name) {
        assert!(name == zone || name.ends_with(&format!(".{zone}")), "{zone} of {name}");
        let rel = f::relative(&name, &zone);
        let back = if rel == "@" { zone.clone() } else { format!("{rel}.{zone}") };
        assert_eq!(back, name);
    }
    assert!(f::enc(s).bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b)));
});
