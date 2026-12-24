//! Security headers of a route (`middlewares.security_headers`, or the
//! document's default), compiled once per snapshot and added to every
//! response of the route that does not carry them yet: the upstream's,
//! the route's `response_headers`, the gateway's own refusals and error
//! pages on the route. HSTS goes on HTTPS responses only.

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue, STRICT_TRANSPORT_SECURITY};
use ployrix_gateway_config::ResolvedSecurityHeaders;
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct Policy {
    hsts: Option<HeaderValue>,
    always: Box<[(HeaderName, HeaderValue)]>,
}

impl Policy {
    /// `None` when nothing is left to add. Headers the route's
    /// `response_headers` name (set or removed) are left to that setting.
    pub fn compile(
        r: &ResolvedSecurityHeaders,
        response_headers: &BTreeMap<String, String>,
    ) -> Result<Option<Self>, String> {
        let owned = |name: &str| {
            response_headers
                .keys()
                .any(|k| ployrix_gateway_config::ruled_header(k).eq_ignore_ascii_case(name))
        };
        let value = |v: &str| HeaderValue::try_from(v).map_err(|e| e.to_string());
        let hsts = match &r.hsts {
            Some(v) if !owned(STRICT_TRANSPORT_SECURITY.as_str()) => Some(value(v)?),
            _ => None,
        };
        let always = r
            .always
            .iter()
            .filter(|(n, _)| !owned(n))
            .map(|(n, v)| Ok((HeaderName::from_static(n), value(v)?)))
            .collect::<Result<Box<[_]>, String>>()?;
        Ok((hsts.is_some() || !always.is_empty()).then_some(Self { hsts, always }))
    }

    /// Adds the headers `h` lacks; HSTS only when the client is on HTTPS.
    #[inline]
    pub fn apply(&self, h: &mut HeaderMap, https: bool) {
        for (name, value) in &self.always {
            if let http::header::Entry::Vacant(e) = h.entry(name) {
                e.insert(value.clone());
            }
        }
        if https
            && let Some(v) = &self.hsts
            && let http::header::Entry::Vacant(e) = h.entry(STRICT_TRANSPORT_SECURITY)
        {
            e.insert(v.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway_config::SecurityHeaders;

    fn policy(profile: &str, owned: &[(&str, &str)]) -> Policy {
        let s: SecurityHeaders =
            serde_json::from_value(serde_json::json!({ "profile": profile })).expect("parses");
        let owned = owned
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Policy::compile(&s.resolve(), &owned)
            .expect("compiles")
            .expect("not empty")
    }

    #[test]
    fn existing_headers_win_and_hsts_needs_https() {
        let p = policy("standard", &[]);
        let mut h = HeaderMap::new();
        h.insert("x-frame-options", HeaderValue::from_static("DENY"));
        p.apply(&mut h, false);
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert!(!h.contains_key(STRICT_TRANSPORT_SECURITY));
        p.apply(&mut h, true);
        assert_eq!(h[STRICT_TRANSPORT_SECURITY], "max-age=31536000");
    }

    #[test]
    fn names_the_route_sets_or_removes_are_left_alone() {
        let p = policy(
            "standard",
            &[("X-Frame-Options", ""), ("Strict-Transport-Security", "x")],
        );
        let mut h = HeaderMap::new();
        p.apply(&mut h, true);
        assert!(!h.contains_key("x-frame-options"));
        assert!(!h.contains_key(STRICT_TRANSPORT_SECURITY));
        assert!(h.contains_key("referrer-policy"));
    }
}
