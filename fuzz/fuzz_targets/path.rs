//! Path safety: a path accepted for routing has no segment that decodes
//! (once) to `.` or `..`, and no encoded `/`, `\` or NUL.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::host::path_is_safe;
use ployrix_gateway::router::prefix_matches;

fn decode(seg: &str) -> Vec<u8> {
    let b = seg.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let hex = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hex(b[i + 1]) * 16 + hex(b[i + 2]));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let (path, prefix) = s.split_once('\n').unwrap_or((s, "/"));
    let _ = prefix_matches(prefix, path);
    if !path_is_safe(path) {
        return;
    }
    for seg in path.split('/') {
        let d = decode(seg);
        assert!(d != b"." && d != b"..", "{path:?}");
        assert!(!d.iter().any(|b| matches!(b, b'/' | b'\\' | 0)), "{path:?}");
    }
});
