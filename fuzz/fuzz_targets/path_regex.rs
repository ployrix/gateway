//! `path_regex`: any text is taken as an expression or refused with a
//! message, its table stays within its bound, and what the gateway says
//! every matching path begins with is true of every path that matches.
//! First line: the expression; the rest: the path.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway_config::path_regex::PathRegex;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let (pattern, path) = s.split_once('\n').unwrap_or((s, "/"));
    let Ok(r) = PathRegex::new(pattern) else {
        return;
    };
    assert_eq!(r.pattern(), pattern);
    assert!(
        r.memory() <= 512 * 1024,
        "{} bytes for {pattern:?}",
        r.memory()
    );
    let matches = r.is_match(path);
    assert_eq!(matches, r.is_match(path));
    if matches {
        assert!(
            path.starts_with(r.fixed()),
            "{pattern:?} matches {path:?} without {:?}",
            r.fixed()
        );
    }
});
