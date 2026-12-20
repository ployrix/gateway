//! Certificate import plans: after the gateway stored a checked PEM pair,
//! the running document gains (or has replaced) a `certificates` entry
//! pointing at it. Nothing is applied here; clients apply the returned
//! document with `PUT /config` and its version as `base`.

use serde::Deserialize;
use serde_json::{Value, json};

/// What the operator sends to import a certificate.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub name: String,
    pub cert_pem: String,
    pub key_pem: String,
    /// Hosts to serve with it: a subset of the certificate's names. All
    /// of them when absent.
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
    /// Answer handshakes no other certificate matches.
    #[serde(default)]
    pub default: Option<bool>,
}

impl std::fmt::Debug for ImportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportRequest")
            .field("name", &self.name)
            .field("cert_pem", &format_args!("{} bytes", self.cert_pem.len()))
            .field("key_pem", &"<redacted>")
            .field("hosts", &self.hosts)
            .field("default", &self.default)
            .finish()
    }
}

/// The body sent on to the gateway: the pair, and the hosts it must cover
/// (checked by the gateway before it writes anything).
pub fn gateway_body(r: &ImportRequest) -> Value {
    json!({"name": r.name, "cert_pem": r.cert_pem, "key_pem": r.key_pem, "hosts": r.hosts})
}

/// How long an imported pair may wait for a configuration that uses it
/// before it is removed (a plan never applied, or refused).
pub const IMPORT_GRACE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Asks the gateway to remove imported pairs nobody uses: not named by the
/// running configuration (the gateway adds those) nor by any applied
/// version, and imported more than `older_than` ago; with `only`, just that
/// pair's folder. Answers the gateway's counts.
pub async fn prune_imports(
    store: &crate::store::Store,
    gateway: &crate::gateway::GatewayApi,
    older_than: std::time::Duration,
    only: Option<&str>,
) -> Result<Value, String> {
    let keep = store
        .applied_certificate_paths()
        .await
        .map_err(|e| e.to_string())?;
    let mut body = json!({"keep": keep, "older_than_seconds": older_than.as_secs()});
    if let Some(o) = only {
        body["only"] = json!(o);
    }
    let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let answer = gateway
        .call(http::Method::POST, "/certificates/prune", Some(bytes))
        .await?;
    let v = answer.json();
    if answer.status.is_success() {
        Ok(v)
    } else {
        Err(v["error"]
            .as_str()
            .unwrap_or("the gateway refused to prune")
            .to_owned())
    }
}

/// Prunes unused imports at start and then every six hours.
pub async fn prune_schedule(store: &crate::store::Store, gateway: &crate::gateway::GatewayApi) {
    loop {
        match prune_imports(store, gateway, IMPORT_GRACE, None).await {
            Ok(v)
                if v["removed"].as_u64().unwrap_or(0) + v["staging"].as_u64().unwrap_or(0) > 0 =>
            {
                tracing::info!(removed = %v["removed"], staging = %v["staging"], "removed unused certificate imports");
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "certificate import cleanup skipped"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
    }
}

/// Hosts the entry will serve: the requested subset of `names`, or all.
pub fn hosts(names: &[String], wanted: Option<&[String]>) -> Result<Vec<String>, String> {
    let Some(wanted) = wanted else {
        return Ok(names.to_vec());
    };
    if wanted.is_empty() {
        return Err("hosts: list at least one, or leave it out for all".into());
    }
    let mut out = Vec::new();
    for h in wanted {
        let h = h.trim().to_ascii_lowercase();
        if !names.contains(&h) {
            return Err(format!("hosts: the certificate does not name '{h}'"));
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok(out)
}

/// `doc` with the `certificates` entry `name` added or replaced. An entry
/// being replaced keeps its `default` unless one is given.
pub fn plan(
    doc: &Value,
    name: &str,
    hosts: &[String],
    cert_path: &str,
    key_path: &str,
    default: Option<bool>,
) -> Result<(Value, Vec<String>), String> {
    let mut doc = doc.clone();
    let acme_named = doc["acme"]["certificates"]
        .as_array()
        .is_some_and(|l| l.iter().any(|c| c["name"] == name));
    if acme_named {
        return Err(format!(
            "'{name}' is an automatic (ACME) certificate; import under another name"
        ));
    }
    let obj = doc
        .as_object_mut()
        .ok_or("the configuration is not an object")?;
    let list = obj
        .entry("certificates")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or("certificates is not a list")?;
    let at = list.iter().position(|c| c["name"] == name);
    let keep_default = at.and_then(|i| list[i]["default"].as_bool());
    let default = default.or(keep_default).unwrap_or(false);
    let mut entry = json!({
        "name": name,
        "hosts": hosts,
        "cert_path": cert_path,
        "key_path": key_path,
    });
    if default {
        entry["default"] = Value::Bool(true);
    }
    let mut notes = vec![format!(
        "serves {} with the imported certificate",
        hosts.join(", ")
    )];
    match at {
        Some(i) => {
            notes.push(format!("replaces the certificate files of '{name}'"));
            list[i] = entry;
        }
        None => list.push(entry),
    }
    Ok((doc, notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        vec!["shop.example".into(), "www.shop.example".into()]
    }

    #[test]
    fn hosts_are_a_subset_of_the_certificate_names() {
        assert_eq!(hosts(&names(), None).unwrap(), names());
        assert_eq!(
            hosts(
                &names(),
                Some(&["WWW.shop.example".into(), "www.shop.example".into()])
            )
            .unwrap(),
            ["www.shop.example"]
        );
        assert!(hosts(&names(), Some(&["other.example".into()])).is_err());
        assert!(hosts(&names(), Some(&[])).is_err());
    }

    #[test]
    fn an_import_adds_or_replaces_an_entry_and_keeps_its_default() {
        let doc = json!({"version": 1, "certificates": [
            {"name": "shop", "hosts": ["shop.example"], "cert_path": "/old/c", "key_path": "/old/k", "default": true}
        ]});
        let (d, notes) = plan(&doc, "shop", &names(), "/new/c", "/new/k", None).unwrap();
        assert_eq!(
            d["certificates"],
            json!([{"name": "shop", "hosts": names(), "cert_path": "/new/c", "key_path": "/new/k", "default": true}])
        );
        assert!(notes.iter().any(|n| n.contains("replaces")));
        let (d, _) = plan(&doc, "blog", &["blog.example".into()], "/b/c", "/b/k", None).unwrap();
        assert_eq!(d["certificates"].as_array().unwrap().len(), 2);
        assert!(d["certificates"][1].get("default").is_none());
        let (d, _) = plan(
            &json!({"version": 1}),
            "a",
            &["a.example".into()],
            "/c",
            "/k",
            Some(true),
        )
        .unwrap();
        assert_eq!(d["certificates"][0]["default"], true);
    }

    #[test]
    fn acme_names_are_not_taken_over_and_keys_never_print() {
        let doc = json!({"acme": {"certificates": [{"name": "shop", "hosts": ["shop.example"]}]}});
        assert!(plan(&doc, "shop", &names(), "/c", "/k", None).is_err());
        let r = ImportRequest {
            name: "a".into(),
            cert_pem: "CERT".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----secret".into(),
            hosts: None,
            default: None,
        };
        let dbg = format!("{r:?}");
        assert!(
            !dbg.contains("secret") && dbg.contains("<redacted>"),
            "{dbg}"
        );
    }
}
