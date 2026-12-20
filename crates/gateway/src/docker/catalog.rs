//! Service catalogs as label sources: Consul's catalog and Nomad's native
//! service discovery. A service opts in with the tag
//! `ployrix.gateway.enable=true`; its other `ployrix.gateway.*` tags are
//! read as the Docker labels are. Each registered instance is one target
//! (its address and port); the instances of one service share an upstream.
//! Only `GET` requests are sent; the token (optional) is read from a file
//! for every list.

use super::client::Endpoint;
use super::labels::{Container, PREFIX};
use http::{HeaderName, HeaderValue};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

/// Services read at most.
const MAX_SERVICES: usize = 2_000;
/// Instances kept at most, all services together.
const MAX_INSTANCES: usize = 10_000;
/// Tags of one instance, at most, and bytes of each.
const MAX_TAGS: usize = 64;
const MAX_TAG_BYTES: usize = 1024;
/// One whole read of the catalog, at most.
const LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Consul,
    Nomad,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Consul => "Consul",
            Kind::Nomad => "Nomad",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Catalog {
    pub kind: Kind,
    /// A file holding the ACL token; read for every list.
    pub token_file: Option<PathBuf>,
    /// Accept instances at loopback addresses (a catalog on the gateway's
    /// own host). Link-local, unspecified and multicast are never taken.
    pub allow_loopback: bool,
}

/// Why an instance's address is not taken as a target, if it is not: a
/// registrant chooses it, so it must not reach the gateway's own host or a
/// cloud metadata service.
fn refused_address(address: &str, allow_loopback: bool) -> Option<&'static str> {
    let Ok(ip) = address.parse::<IpAddr>() else {
        return Some("its address is not an IP address (names are not resolved)");
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    if ip.is_unspecified() || ip.is_multicast() || link_local {
        Some("its address is unspecified, multicast or link-local")
    } else if ip.is_loopback() && !allow_loopback {
        Some("its address is loopback (--catalog-allow-loopback takes it)")
    } else {
        None
    }
}

/// Tags within the limits, else why not.
fn tags_ok(tags: &[String]) -> bool {
    tags.len() <= MAX_TAGS && tags.iter().all(|t| t.len() <= MAX_TAG_BYTES)
}

fn enabled(tags: &[String]) -> bool {
    tags.iter().any(|t| t == &format!("{PREFIX}enable=true"))
}

/// `key=value` tags as labels; tags without `=` are not labels. A key
/// given twice keeps its first value.
fn labels(tags: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for t in tags {
        if let Some((k, v)) = t.split_once('=') {
            out.entry(k.to_owned()).or_insert_with(|| v.to_owned());
        }
    }
    out
}

/// Letters, digits, `-`, `_`, `.`, starting with a letter or digit (so
/// never `.` or `..`), at most 128 bytes: what goes into a path or a
/// report from a catalog answer.
fn plain(s: &str) -> bool {
    s.len() <= 128
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// One registered instance, as read from a catalog.
struct Found<'a> {
    group: String,
    name: String,
    id: &'a str,
    address: &'a str,
    port: u16,
    tags: &'a [String],
    order: i64,
}

/// An instance id (never put into a path): `plain`, or Nomad's
/// `_nomad-task-…` form.
fn id_ok(id: &str) -> bool {
    plain(id.strip_prefix('_').unwrap_or(id))
}

fn instance(f: Found<'_>) -> Container {
    let ip = f.address.parse::<IpAddr>().ok();
    Container {
        id: f.id.to_owned(),
        name: f.name,
        created: f.order,
        labels: labels(f.tags),
        networks: BTreeMap::from([("catalog".to_owned(), ip)]),
        ports: if f.port == 0 {
            Vec::new()
        } else {
            vec![f.port]
        },
        group: Some(f.group),
        dnsrr: false,
    }
}

impl Catalog {
    async fn headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
        let Some(f) = &self.token_file else {
            return Ok(Vec::new());
        };
        let t = crate::tls::read_credential_file_async(f)
            .await
            .map_err(|e| format!("{} token file: {e}", self.kind.label()))?;
        let t = t.trim();
        if t.is_empty() {
            return Err(format!("the {} token file is empty", self.kind.label()));
        }
        let mut v = HeaderValue::try_from(t)
            .map_err(|_| format!("the {} token is not a valid header", self.kind.label()))?;
        v.set_sensitive(true);
        let name = match self.kind {
            Kind::Consul => "x-consul-token",
            Kind::Nomad => "x-nomad-token",
        };
        Ok(vec![(HeaderName::from_static(name), v)])
    }

    /// Every registered instance of the services that opted in.
    pub async fn list(&self, ep: &Endpoint) -> Result<Vec<Container>, String> {
        let h = self.headers().await?;
        let read = async {
            match self.kind {
                Kind::Consul => consul(ep, &h, self.allow_loopback).await,
                Kind::Nomad => nomad(ep, &h, self.allow_loopback).await,
            }
        };
        tokio::time::timeout(LIST_TIMEOUT, read)
            .await
            .map_err(|_| {
                format!(
                    "{}: the catalog took more than 60 s to read",
                    self.kind.label()
                )
            })?
    }
}

/// Skips an instance, with the reason in the log.
fn skip(kind: Kind, name: &str, why: &str) {
    tracing::warn!(
        catalog = kind.label(),
        instance = name,
        "label provider: instance skipped: {why}"
    );
}

async fn consul(
    ep: &Endpoint,
    h: &[(HeaderName, HeaderValue)],
    allow_loopback: bool,
) -> Result<Vec<Container>, String> {
    let services: BTreeMap<String, Option<Vec<String>>> =
        ep.get_json("/v1/catalog/services", h).await?;
    if services.len() > MAX_SERVICES {
        return Err(format!("Consul: more than {MAX_SERVICES} services"));
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Entry {
        node: Node,
        service: Svc,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Node {
        #[serde(default)]
        node: String,
        #[serde(default)]
        address: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Svc {
        #[serde(rename = "ID", default)]
        id: String,
        #[serde(default)]
        address: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        tags: Option<Vec<String>>,
        #[serde(default)]
        create_index: i64,
    }
    let mut out = Vec::new();
    for (name, tags) in services
        .iter()
        .filter_map(|(n, t)| Some((n, t.as_ref()?)))
        .filter(|(_, t)| enabled(t))
    {
        if !plain(name) {
            continue;
        }
        // Only instances whose health checks pass.
        let entries: Vec<Entry> = ep
            .get_json(&format!("/v1/health/service/{name}?passing=true"), h)
            .await?;
        for e in entries {
            if out.len() >= MAX_INSTANCES {
                return Err(format!("Consul: more than {MAX_INSTANCES} instances"));
            }
            if !id_ok(&e.service.id) || !plain(&e.node.node) {
                continue;
            }
            let address = if e.service.address.is_empty() {
                &e.node.address
            } else {
                &e.service.address
            };
            let tags = e.service.tags.unwrap_or_else(|| tags.clone());
            let shown = format!("{name}@{}", e.node.node);
            if let Some(why) = refused_address(address, allow_loopback) {
                skip(Kind::Consul, &shown, why);
                continue;
            }
            if !tags_ok(&tags) {
                skip(
                    Kind::Consul,
                    &shown,
                    "more than 64 tags or a tag over 1 KiB",
                );
                continue;
            }
            let id = format!("{}-{}", e.node.node, e.service.id);
            out.push(instance(Found {
                group: format!("consul:{name}"),
                name: shown,
                id: &id,
                address,
                port: e.service.port,
                tags: &tags,
                order: e.service.create_index,
            }));
        }
    }
    Ok(out)
}

async fn nomad(
    ep: &Endpoint,
    h: &[(HeaderName, HeaderValue)],
    allow_loopback: bool,
) -> Result<Vec<Container>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Namespace {
        #[serde(default)]
        namespace: String,
        #[serde(default)]
        services: Option<Vec<Stub>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Stub {
        #[serde(default)]
        service_name: String,
        #[serde(default)]
        tags: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Reg {
        #[serde(rename = "ID", default)]
        id: String,
        #[serde(default)]
        address: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        tags: Option<Vec<String>>,
        #[serde(default)]
        create_index: i64,
    }
    let spaces: Vec<Namespace> = ep.get_json("/v1/services?namespace=*", h).await?;
    let mut out = Vec::new();
    let mut seen = 0usize;
    for ns in &spaces {
        if !plain(&ns.namespace) {
            continue;
        }
        for s in ns.services.iter().flatten() {
            seen += 1;
            if seen > MAX_SERVICES {
                return Err(format!("Nomad: more than {MAX_SERVICES} services"));
            }
            let tags = s.tags.clone().unwrap_or_default();
            if !enabled(&tags) || !plain(&s.service_name) {
                continue;
            }
            let regs: Vec<Reg> = ep
                .get_json(
                    &format!("/v1/service/{}?namespace={}", s.service_name, ns.namespace),
                    h,
                )
                .await?;
            for r in regs {
                if out.len() >= MAX_INSTANCES {
                    return Err(format!("Nomad: more than {MAX_INSTANCES} instances"));
                }
                if !id_ok(&r.id) {
                    continue;
                }
                let own = r.tags.unwrap_or_else(|| tags.clone());
                let shown = format!("{}/{}/{}", ns.namespace, s.service_name, r.id);
                if let Some(why) = refused_address(&r.address, allow_loopback) {
                    skip(Kind::Nomad, &shown, why);
                    continue;
                }
                if !tags_ok(&own) {
                    skip(Kind::Nomad, &shown, "more than 64 tags or a tag over 1 KiB");
                    continue;
                }
                out.push(instance(Found {
                    group: format!("nomad:{}/{}", ns.namespace, s.service_name),
                    name: format!("{}/{}", ns.namespace, s.service_name),
                    id: &r.id,
                    address: &r.address,
                    port: r.port,
                    tags: &own,
                    order: r.create_index,
                }));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file larger than a credential file may be.
    fn oversized(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("pgw-{tag}-{}", std::process::id()));
        std::fs::write(&p, vec![b'a'; 2 * crate::tls::MAX_CREDENTIAL_FILE as usize])
            .expect("write");
        p
    }

    #[test]
    fn a_token_file_is_read_as_a_credential_file() {
        let big = oversized("catalog-token");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let catalog = |file: std::path::PathBuf| Catalog {
            kind: Kind::Consul,
            token_file: Some(file),
            allow_loopback: false,
        };
        let err = rt
            .block_on(catalog(big.clone()).headers())
            .expect_err("refused");
        assert!(err.contains("larger than 65536 bytes"), "{err}");
        let err = rt
            .block_on(catalog(std::env::temp_dir()).headers())
            .expect_err("refused");
        assert!(err.contains("not a regular file"), "{err}");
        let _ = std::fs::remove_file(big);
    }

    #[test]
    fn tags_become_labels() {
        let t: Vec<String> = [
            "ployrix.gateway.enable=true",
            "ployrix.gateway.hosts=a.test",
            "v2",
            "ployrix.gateway.hosts=b.test",
        ]
        .map(String::from)
        .into();
        assert!(enabled(&t));
        let l = labels(&t);
        assert_eq!(l["ployrix.gateway.hosts"], "a.test");
        assert!(!l.contains_key("v2"));
        assert!(!enabled(&["ployrix.gateway.enable=false".into()]));
        assert!(plain("web-1.node_a") && id_ok("_nomad-task-1") && !id_ok("_.."));
        assert!(!plain("../x") && !plain("..") && !plain(".") && !plain("") && !plain("a/b"));
        let found = |group: &str, address: &'static str, port| Found {
            group: group.into(),
            name: "n".into(),
            id: "i",
            address,
            port,
            tags: &t,
            order: 0,
        };
        let c = instance(found("consul:web", "10.0.0.7", 8080));
        assert_eq!(c.networks["catalog"], Some("10.0.0.7".parse().unwrap()));
        assert_eq!(
            (c.ports.as_slice(), c.group()),
            (&[8080][..], "consul:web".to_owned())
        );
        let named = instance(found("g", "host.example", 80));
        assert_eq!(named.networks["catalog"], None);
    }

    #[test]
    fn addresses_a_registrant_must_not_reach_are_refused() {
        for a in [
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "::ffff:169.254.169.254",
            "db.internal",
        ] {
            assert!(refused_address(a, true).is_some(), "{a}");
        }
        for a in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(refused_address(a, false).is_some(), "{a}");
            assert!(refused_address(a, true).is_none(), "{a}");
        }
        for a in ["10.0.0.7", "192.0.2.10", "2001:db8::5"] {
            assert!(refused_address(a, false).is_none(), "{a}");
        }
        assert!(tags_ok(&vec!["a=b".to_owned(); 64]) && !tags_ok(&vec!["a=b".to_owned(); 65]));
        assert!(!tags_ok(&["x".repeat(1025)]));
    }
}
