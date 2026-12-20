//! The path routes are matched by: for any request path it starts with
//! `/`, has one slash per separator and no `;` parameters, and reading it
//! again changes nothing, so no two parts of the gateway can take one
//! path for two. A path accepted as safe stays safe in that form, and the
//! part a front controller is handed is a path of the same kind.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::host::path_is_safe;
use ployrix_gateway::router::{front_routed, match_path, prefix_matches};
use std::borrow::Cow;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    // None of them panics, whatever the text.
    let _ = path_is_safe(s);
    let _ = front_routed(s);
    let _ = match_path(s);
    // A request path starts with a slash.
    if !s.starts_with('/') {
        return;
    }
    let read = match_path(s);
    assert!(read.starts_with('/'), "{s:?} -> {read:?}");
    assert!(!read.contains("//"), "{s:?} -> {read:?}");
    assert!(!read.contains(';'), "{s:?} -> {read:?}");
    // Read again, it is itself, and nothing is built for it.
    let again = match_path(&read);
    assert_eq!(again, read, "{s:?}");
    assert!(matches!(again, Cow::Borrowed(_)), "{s:?} -> {read:?}");
    // Every segment boundary of it is a prefix a route could name.
    assert!(prefix_matches("/", &read));
    for (i, _) in read.match_indices('/').filter(|(i, _)| *i > 0) {
        assert!(prefix_matches(&read[..i], &read), "{read:?} at {i}");
    }
    // What a front controller is handed is the tail of the path, and a
    // path of the same kind.
    if let Some((dir, rest)) = front_routed(&read) {
        assert!(rest.starts_with('/'), "{read:?} -> {rest:?}");
        assert!(read.starts_with(dir) && read.ends_with(rest), "{read:?} -> {dir:?} {rest:?}");
        assert!(dir.len() + rest.len() < read.len(), "{read:?} -> {dir:?} {rest:?}");
        assert!(dir.is_empty() || dir.starts_with('/'), "{read:?} -> {dir:?}");
        assert!(matches!(match_path(rest), Cow::Borrowed(_)), "{read:?} -> {rest:?}");
    }
    // A safe path is safe as routes read it, and holds no encoded form
    // of what was taken out or of a separator.
    if path_is_safe(s) {
        assert!(path_is_safe(&read), "{s:?} -> {read:?}");
        let lower = read.to_ascii_lowercase();
        for encoded in ["%3b", "%2f", "%5c", "%00"] {
            assert!(!lower.contains(encoded), "{s:?} -> {read:?}");
        }
        for seg in read.split('/') {
            assert!(seg != "." && seg != "..", "{s:?} -> {read:?}");
        }
    }
});
