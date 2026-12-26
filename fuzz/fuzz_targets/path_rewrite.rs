//! `replace_regex`: any text is taken as an expression and what to put in
//! its place, or refused with a message. What it makes of a path that was
//! accepted is a path that would have been accepted: it starts with one
//! slash, holds no dot segment or separator in disguise, and is a request
//! target as it stands. A path without the expression in it stays as it is.
//! First line: the expression; second: what to put there; the rest: the path.
#![no_main]
use http::uri::PathAndQuery;
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::host::path_is_safe;
use ployrix_gateway::router::Rewrite;
use ployrix_gateway_config::PathRewrite;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = s.splitn(3, '\n');
    let (regex, with) = (lines.next().unwrap_or(""), lines.next().unwrap_or("/$0"));
    let path = lines.next().unwrap_or("/");
    let rewrite = PathRewrite::ReplaceRegex {
        regex: regex.into(),
        with: with.into(),
    };
    let Ok(rewrite) = Rewrite::new(&rewrite, "/") else {
        return;
    };
    // As a request brings it: hyper takes no other path, the proxy no
    // unsafe one.
    if !path.starts_with('/')
        || path.contains(['?', '#'])
        || PathAndQuery::try_from(path).is_err()
        || !path_is_safe(path)
    {
        return;
    }
    let changes = rewrite.changes(path);
    let Ok(out) = rewrite.apply(path, None) else {
        return;
    };
    assert!(out.starts_with('/') && !out.starts_with("//"), "{path:?} -> {out:?}");
    assert!(path_is_safe(&out), "{path:?} -> {out:?}");
    assert!(!out.contains(['?', '#']), "{path:?} -> {out:?}");
    assert!(PathAndQuery::try_from(out.as_str()).is_ok(), "{path:?} -> {out:?}");
    assert_eq!(rewrite.apply(path, Some("a=1")), Ok(format!("{out}?a=1")));
    if !changes && !path.starts_with("//") {
        assert_eq!(out, path, "no match");
    }
});
