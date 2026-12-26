//! The label builder: `ployrix.gateway.*` labels for a container, as a
//! Compose `labels:` list and as `docker run --label` arguments, from a few
//! choices. Text only: nothing here talks to Docker or changes a container.
//! Labels take effect when the operator recreates the container with them
//! (`docker compose up -d`, or `docker run` again); the panel says so and
//! never does it. The grammar is the gateway's (`docker::labels`); tests
//! read every generated set back with it.

use serde::Deserialize;
use std::collections::BTreeMap;

const PREFIX: &str = "ployrix.gateway.";

/// TLS modes of the `tls` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Tls {
    #[default]
    Auto,
    Acme,
    File,
    Off,
}

/// Browser cache choice: none, static assets, or WordPress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Cache {
    #[default]
    None,
    Static,
    Wordpress,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub hosts: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub strip_path: bool,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub cache: Cache,
}

/// The labels, and the same as Compose and `docker run` text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Built {
    pub labels: BTreeMap<String, String>,
    pub compose: String,
    pub docker_run: String,
}

fn host_ok(h: &str) -> bool {
    let h = h.strip_prefix("*.").unwrap_or(h);
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A name a public CA can issue a certificate for: the gateway's rule
/// (`quick::public_name`); the API tests read generated labels back with
/// the gateway, so the two cannot drift apart silently.
fn public_name(h: &str) -> bool {
    const LOCAL: [&str; 7] = [
        ".localhost",
        ".local",
        ".lan",
        ".test",
        ".internal",
        ".home.arpa",
        ".example",
    ];
    h.contains('.') && h != "localhost" && !LOCAL.iter().any(|s| h.ends_with(s))
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The labels for `r`, or what is wrong.
pub fn build(r: &Request) -> Result<Built, String> {
    let hosts: Vec<String> = r
        .hosts
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if hosts.is_empty() || hosts.len() > 16 {
        return Err("give 1 to 16 host names".into());
    }
    if let Some(bad) = hosts.iter().find(|h| !host_ok(h)) {
        return Err(format!("{bad:?} is not a host name"));
    }
    if hosts.iter().any(|h| h.starts_with("*.")) && matches!(r.tls, Tls::Auto | Tls::Acme) {
        return Err("a wildcard name needs tls off or file (no HTTP-01 certificate)".into());
    }
    if r.tls == Tls::Acme
        && let Some(h) = hosts.iter().find(|h| !public_name(h))
    {
        return Err(format!(
            "a public CA does not issue certificates for {h}; use tls auto, file or off"
        ));
    }
    let mut l = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        l.insert(format!("{PREFIX}{k}"), v);
    };
    put("enable", "true".into());
    put("hosts", hosts.join(","));
    if let Some(p) = r.port {
        if p == 0 {
            return Err("port: 1 to 65535".into());
        }
        put("port", p.to_string());
    }
    if let Some(p) = r
        .path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "/")
    {
        let unprintable = |c: char| c.is_whitespace() || c.is_control();
        if !p.starts_with('/') || p.contains(unprintable) || p.len() > 256 {
            return Err("path: a prefix such as /api".into());
        }
        put("path", p.into());
        if r.strip_path {
            put("strip_path", "true".into());
        }
    } else if r.strip_path {
        return Err("strip_path needs a path prefix".into());
    }
    match r.tls {
        Tls::Auto => {}
        Tls::Acme => put("tls", "acme".into()),
        Tls::File => put("tls", "file".into()),
        Tls::Off => put("tls", "off".into()),
    }
    if let Some(n) = r
        .network
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        if !name_ok(n) {
            return Err(format!("{n:?} is not a Docker network name"));
        }
        put("network", n.into());
    }
    if r.compress {
        put("compress", "true".into());
    }
    match r.cache {
        Cache::None => {}
        Cache::Static => put("cache", "static".into()),
        Cache::Wordpress => put("optimize", "wordpress".into()),
    }
    // Both forms are pasted. The other values hold no quotes or shell
    // characters, but a path can, and somebody else may have chosen it.
    // Compose puts a variable in the place of `$NAME`; `$$` is one $.
    let compose = std::iter::once("labels:".to_owned())
        .chain(l.iter().map(|(k, v)| {
            let label = format!("{k}={}", v.replace('$', "$$"));
            format!("  - {}", serde_json::to_string(&label).unwrap_or_default())
        }))
        .collect::<Vec<_>>()
        .join("\n");
    // Between single quotes only their end is special to a shell.
    let docker_run = l
        .iter()
        .map(|(k, v)| format!("--label '{k}={}'", v.replace('\'', r"'\''")))
        .collect::<Vec<_>>()
        .join(" \\\n  ");
    Ok(Built {
        labels: l,
        compose,
        docker_run,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(hosts: &[&str]) -> Request {
        Request {
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            port: None,
            path: None,
            strip_path: false,
            tls: Tls::Auto,
            network: None,
            compress: false,
            cache: Cache::None,
        }
    }

    #[test]
    fn a_full_set_is_written_in_both_forms() {
        let mut r = req(&["Shop.Example.", "www.shop.example"]);
        r.port = Some(8080);
        r.path = Some("/api".into());
        r.strip_path = true;
        r.network = Some("shop_default".into());
        r.compress = true;
        r.cache = Cache::Wordpress;
        let b = build(&r).unwrap();
        assert_eq!(
            b.labels["ployrix.gateway.hosts"],
            "shop.example,www.shop.example"
        );
        assert_eq!(b.labels["ployrix.gateway.optimize"], "wordpress");
        assert!(
            b.compose
                .starts_with("labels:\n  - \"ployrix.gateway.compress=true\"")
        );
        assert!(b.docker_run.contains("--label 'ployrix.gateway.port=8080'"));
        assert!(
            !b.labels.contains_key("ployrix.gateway.tls"),
            "auto is the default"
        );
    }

    /// Both forms are pasted, one into a shell and one into a Compose file.
    /// What a path holds arrives there as it is.
    #[test]
    fn a_path_is_not_read_by_a_shell_or_by_compose() {
        for path in [
            "/it's",
            "/x'$(id)'",
            "/$HOME/${HOME}",
            "/`id`",
            "/a\\b\"c",
            "/a;b&c|d*",
        ] {
            let mut r = req(&["app.example"]);
            r.path = Some(path.into());
            let b = build(&r).expect(path);
            let label = format!("ployrix.gateway.path={path}");
            let printed = format!("printf '%s\\n' {}", b.docker_run);
            let sh = std::process::Command::new("sh")
                .args(["-c", &printed])
                .output()
                .expect("sh");
            let said = String::from_utf8_lossy(&sh.stdout);
            assert!(said.lines().any(|l| l == label), "{path}: {said}");
            assert_eq!(said.lines().count(), 2 * b.labels.len(), "{path}: {said}");
            // (Compose reads `$$` as one $, and a single one as a variable.)
            let lines: Vec<&str> = b.compose.lines().collect();
            let quoted = lines.iter().find(|l| l.contains("gateway.path=")).unwrap();
            let text: String = serde_json::from_str(quoted.trim_start_matches("  - ")).unwrap();
            assert_eq!(text, label.replace('$', "$$"));
        }
    }

    #[test]
    fn bad_choices_are_refused() {
        assert!(build(&req(&[])).is_err());
        assert!(
            build(&req(&["bad host"]))
                .unwrap_err()
                .contains("host name")
        );
        assert!(
            build(&req(&["*.example.com"]))
                .unwrap_err()
                .contains("wildcard")
        );
        let mut r = req(&["intranet.lan"]);
        r.tls = Tls::Acme;
        assert!(build(&r).unwrap_err().contains("public CA"));
        let mut r = req(&["*.example.com"]);
        r.tls = Tls::Off;
        assert!(build(&r).is_ok());
        let mut r = req(&["a.example"]);
        r.strip_path = true;
        assert!(build(&r).is_err());
        r.strip_path = false;
        for path in ["api", "/a b", "/a\u{1b}[2J", "/a\nb"] {
            r.path = Some(path.into());
            assert!(build(&r).is_err(), "{path:?}");
        }
        r.path = None;
        r.network = Some("net;rm".into());
        assert!(build(&r).is_err());
        r.network = None;
        r.port = Some(0);
        assert!(build(&r).is_err());
    }
}
