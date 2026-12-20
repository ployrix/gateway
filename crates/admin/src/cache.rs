//! The panel's page-cache requests to the gateway: what a purge may say and
//! how the statistics query is built. Pure functions, so every bound is
//! tested without a gateway. The gateway checks them again.

use serde::Deserialize;

const MAX_URLS: usize = 256;
const MAX_URL_BYTES: usize = 2048;
const MAX_TAGS: usize = 256;
const MAX_TAG_BYTES: usize = 128;
const MAX_HOST_BYTES: usize = 253;

/// A purge as the panel receives it: the tenant, a host (optional only for
/// `all` and `tags`), and exactly one of `all`, `urls` or `tags`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeRequest {
    pub tenant: String,
    #[serde(default)]
    pub host: Option<String>,
    /// Everything of the tenant (or of the host).
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Mark the pages of `urls` or `tags` stale (refreshed in the
    /// background) instead of removing them.
    #[serde(default)]
    pub soft: bool,
}

impl PurgeRequest {
    /// `"all"`, `"urls"`, `"tags"`, or `"urls_soft"` or `"tags_soft"`, for
    /// the audit trail.
    pub fn kind(&self) -> &'static str {
        match (self.all, !self.urls.is_empty(), self.soft) {
            (true, _, _) => "all",
            (_, true, false) => "urls",
            (_, true, true) => "urls_soft",
            (_, _, false) => "tags",
            (_, _, true) => "tags_soft",
        }
    }

    /// How many URLs or tags it names.
    pub fn count(&self) -> usize {
        self.urls.len() + self.tags.len()
    }
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= MAX_HOST_BYTES
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn tenant_ok(t: &str) -> bool {
    ployrix_gateway_config::is_valid_id(t)
}

/// The JSON the gateway's `POST /cache/purge` takes, or what to fix.
pub fn purge_body(p: &PurgeRequest) -> Result<serde_json::Value, String> {
    if !tenant_ok(&p.tenant) {
        return Err("tenant: 1 to 128 characters of a-z, 0-9, '.', '_' or '-'".into());
    }
    let host = p.host.as_deref().map(str::to_ascii_lowercase);
    if let Some(h) = &host
        && !host_ok(h)
    {
        return Err("host: a DNS name (letters, digits, '.' and '-')".into());
    }
    if p.soft && !p.all && p.urls.is_empty() && p.tags.is_empty() {
        return Err("a soft purge names urls or tags".into());
    }
    let chosen =
        usize::from(p.all) + usize::from(!p.urls.is_empty()) + usize::from(!p.tags.is_empty());
    if chosen != 1 {
        return Err("give exactly one of all, urls or tags".into());
    }
    if !p.urls.is_empty() && host.is_none() {
        return Err("urls need a host".into());
    }
    if p.soft && p.all {
        return Err("a soft purge names urls or tags".into());
    }
    if p.urls.len() > MAX_URLS
        || p.urls.iter().any(|u| {
            !u.starts_with('/')
                || u.starts_with("//")
                || u.contains('#')
                || u.len() > MAX_URL_BYTES
                || u.bytes().any(|b| !b.is_ascii_graphic())
        })
    {
        return Err(format!(
            "urls: at most {MAX_URLS}, each a path starting with '/' (an optional query, no spaces or #, at most {MAX_URL_BYTES} characters)"
        ));
    }
    if p.tags.len() > MAX_TAGS
        || p.tags.iter().any(|t| {
            t.is_empty()
                || t.len() > MAX_TAG_BYTES
                || t.bytes().any(|b| !b.is_ascii_graphic() || b == b',')
        })
    {
        return Err(format!(
            "tags: at most {MAX_TAGS}, each 1 to {MAX_TAG_BYTES} visible characters without a comma"
        ));
    }
    let mut body = serde_json::json!({ "tenant": p.tenant });
    if let Some(h) = host {
        body["host"] = h.into();
    }
    if !p.urls.is_empty() {
        body["urls"] = serde_json::json!(p.urls);
    }
    if !p.tags.is_empty() {
        body["tags"] = serde_json::json!(p.tags);
    }
    if p.soft {
        body["soft"] = true.into();
    }
    Ok(body)
}

/// The query string of the gateway's `GET /cache/stats`.
pub fn stats_path(tenant: Option<&str>, host: Option<&str>) -> Result<String, String> {
    let mut q = Vec::new();
    if let Some(t) = tenant.filter(|t| !t.is_empty()) {
        if !tenant_ok(t) {
            return Err("tenant: 1 to 128 characters of a-z, 0-9, '.', '_' or '-'".into());
        }
        q.push(format!("tenant={t}"));
    }
    if let Some(h) = host.filter(|h| !h.is_empty()) {
        let h = h.to_ascii_lowercase();
        if !host_ok(&h) {
            return Err("host: a DNS name (letters, digits, '.' and '-')".into());
        }
        q.push(format!("host={h}"));
    }
    Ok(if q.is_empty() {
        "/cache/stats".to_owned()
    } else {
        format!("/cache/stats?{}", q.join("&"))
    })
}

/// The query string of the gateway's `GET /cache/paths`. Tenant and host
/// are required; the prefix starts with `/` and is percent-encoded here.
pub fn paths_path(
    tenant: &str,
    host: &str,
    prefix: Option<&str>,
    limit: Option<u32>,
) -> Result<String, String> {
    if !tenant_ok(tenant) {
        return Err("tenant: 1 to 128 characters of a-z, 0-9, '.', '_' or '-'".into());
    }
    let host = host.to_ascii_lowercase();
    if !host_ok(&host) {
        return Err("host: a DNS name (letters, digits, '.' and '-')".into());
    }
    let mut out = format!("/cache/paths?tenant={tenant}&host={host}");
    if let Some(p) = prefix.filter(|p| !p.is_empty()) {
        if !p.starts_with('/')
            || p.len() > MAX_URL_BYTES
            || p.bytes().any(|b| !b.is_ascii_graphic())
        {
            return Err("prefix: a path starting with '/', visible characters only".into());
        }
        out.push_str("&prefix=");
        for b in p.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    if let Some(l) = limit {
        if !(1..=100).contains(&l) {
            return Err("limit: 1 to 100".into());
        }
        out.push_str(&format!("&limit={l}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(json: serde_json::Value) -> PurgeRequest {
        serde_json::from_value(json).expect("request")
    }

    #[test]
    fn a_purge_says_one_thing_about_one_tenant() {
        let all = req(serde_json::json!({"tenant": "shop", "all": true}));
        assert_eq!(
            purge_body(&all).unwrap(),
            serde_json::json!({"tenant": "shop"})
        );
        assert_eq!(all.kind(), "all");
        let host = req(serde_json::json!({"tenant": "shop", "host": "Shop.Test", "all": true}));
        assert_eq!(
            purge_body(&host).unwrap(),
            serde_json::json!({"tenant": "shop", "host": "shop.test"})
        );
        let urls =
            req(serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a", "/b?x=1"]}));
        assert_eq!(
            purge_body(&urls).unwrap(),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a", "/b?x=1"]})
        );
        assert_eq!((urls.kind(), urls.count()), ("urls", 2));
        let tags = req(serde_json::json!({"tenant": "shop", "tags": ["post-1"]}));
        assert_eq!(
            purge_body(&tags).unwrap(),
            serde_json::json!({"tenant": "shop", "tags": ["post-1"]})
        );
        assert_eq!(tags.kind(), "tags");
    }

    #[test]
    fn a_soft_purge_is_for_urls_and_tags_and_is_audited_as_such() {
        let urls = req(
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a"], "soft": true}),
        );
        assert_eq!(
            purge_body(&urls).unwrap(),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a"], "soft": true})
        );
        assert_eq!(urls.kind(), "urls_soft");
        let tags = req(serde_json::json!({"tenant": "shop", "tags": ["post-1"], "soft": true}));
        assert_eq!(purge_body(&tags).unwrap()["soft"], true);
        assert_eq!(tags.kind(), "tags_soft");
        // Not asked for: not in the body.
        let hard = req(serde_json::json!({"tenant": "shop", "tags": ["post-1"]}));
        assert!(purge_body(&hard).unwrap().get("soft").is_none());
        // Everything is always removed.
        let all = req(serde_json::json!({"tenant": "shop", "all": true, "soft": true}));
        assert!(purge_body(&all).is_err());
        // Soft with nothing to name is refused with that reason, not as
        // a request for everything.
        let none = req(serde_json::json!({"tenant": "shop", "soft": true}));
        assert_eq!(
            purge_body(&none).unwrap_err(),
            "a soft purge names urls or tags"
        );
    }

    #[test]
    fn what_is_not_clear_is_refused() {
        for bad in [
            serde_json::json!({"tenant": "shop"}),
            serde_json::json!({"tenant": "shop", "all": false}),
            serde_json::json!({"tenant": "shop", "all": true, "tags": ["a"]}),
            serde_json::json!({"tenant": "", "all": true}),
            serde_json::json!({"tenant": "Shop Co", "all": true}),
            serde_json::json!({"tenant": "shop", "host": "a b", "all": true}),
            serde_json::json!({"tenant": "shop", "host": "a/b", "all": true}),
            serde_json::json!({"tenant": "shop", "urls": ["/a"]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["a"]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["//x"]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a b"]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": ["/a#x"]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": [format!("/{}", "a".repeat(2048))]}),
            serde_json::json!({"tenant": "shop", "host": "a.test", "urls": (0..257).map(|i| format!("/{i}")).collect::<Vec<_>>()}),
            serde_json::json!({"tenant": "shop", "tags": [""]}),
            serde_json::json!({"tenant": "shop", "tags": ["a,b"]}),
            serde_json::json!({"tenant": "shop", "tags": ["t".repeat(129)]}),
            serde_json::json!({"tenant": "shop", "tags": (0..257).map(|i| format!("t{i}")).collect::<Vec<_>>()}),
        ] {
            assert!(purge_body(&req(bad.clone())).is_err(), "{bad}");
        }
        assert!(
            serde_json::from_value::<PurgeRequest>(
                serde_json::json!({"tenant": "a", "all": true, "x": 1})
            )
            .is_err()
        );
    }

    #[test]
    fn the_statistics_query_carries_only_plain_names() {
        assert_eq!(stats_path(None, None).unwrap(), "/cache/stats");
        assert_eq!(stats_path(Some(""), Some("")).unwrap(), "/cache/stats");
        assert_eq!(
            stats_path(Some("shop"), Some("A.test")).unwrap(),
            "/cache/stats?tenant=shop&host=a.test"
        );
        assert_eq!(
            stats_path(None, Some("a.test")).unwrap(),
            "/cache/stats?host=a.test"
        );
        for (t, h) in [
            (Some("a&host=b"), None),
            (Some("a b"), None),
            (None, Some("a&tenant=b")),
            (None, Some("a%41")),
            (None, Some("a?b")),
        ] {
            assert!(stats_path(t, h).is_err(), "{t:?} {h:?}");
        }
    }

    #[test]
    fn the_paths_query_is_checked_and_encoded() {
        assert_eq!(
            paths_path("shop", "A.test", Some("/a?x&y"), Some(5)).unwrap(),
            "/cache/paths?tenant=shop&host=a.test&prefix=/a%3Fx%26y&limit=5"
        );
        assert_eq!(
            paths_path("shop", "a.test", None, None).unwrap(),
            "/cache/paths?tenant=shop&host=a.test"
        );
        assert!(paths_path("", "a.test", None, None).is_err());
        assert!(paths_path("shop", "a/b", None, None).is_err());
        assert!(paths_path("shop", "a.test", Some("x"), None).is_err());
        assert!(paths_path("shop", "a.test", Some("/a b"), None).is_err());
        assert!(paths_path("shop", "a.test", None, Some(0)).is_err());
        assert!(paths_path("shop", "a.test", None, Some(101)).is_err());
    }
}
