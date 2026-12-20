//! Path prefixes of exclusions. The same rule as Ployrix's domain paths
//! (`ployrix_core::canonical_path`; a test in Ployrix checks they agree), so
//! a prefix renders into a regular expression without escaping beyond `.`.

/// Longest path prefix, in bytes.
pub const MAX_PATH_LEN: usize = 256;

/// `/a/b` from ` /a/b/ `: starts with `/`, no trailing `/`, no empty, `.`
/// or `..` segments, segments of `[A-Za-z0-9._~-]` only. An empty input
/// or `/` is `/`.
pub fn canonical_path(raw: &str) -> Result<String, &'static str> {
    let p = raw.trim();
    if p.is_empty() || p == "/" {
        return Ok("/".to_owned());
    }
    if !p.starts_with('/') {
        return Err("must start with '/'");
    }
    let p = p.strip_suffix('/').unwrap_or(p);
    if p.len() > MAX_PATH_LEN {
        return Err("must be at most 256 characters");
    }
    for seg in p[1..].split('/') {
        if seg.is_empty() {
            return Err("must not contain empty segments ('//')");
        }
        if seg == "." || seg == ".." {
            return Err("must not contain '.' or '..' segments");
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            return Err("segments may only contain letters, digits, '-', '_', '.' and '~'");
        }
    }
    Ok(p.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths() {
        assert_eq!(canonical_path("").unwrap(), "/");
        assert_eq!(canonical_path(" /api/ ").unwrap(), "/api");
        assert_eq!(canonical_path("/a.b/c~d_e-f").unwrap(), "/a.b/c~d_e-f");
        for bad in [
            "api", "/a//b", "/a/../b", "/./a", "/a b", "/a%2fb", "/ä", "/a\"b",
        ] {
            assert!(canonical_path(bad).is_err(), "{bad}");
        }
        assert!(canonical_path(&format!("/{}", "a".repeat(256))).is_err());
        assert!(canonical_path(&format!("/{}", "a".repeat(255))).is_ok());
    }
}
