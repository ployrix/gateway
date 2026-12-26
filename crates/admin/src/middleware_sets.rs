//! Middleware sets: a named group of route middlewares (headers, limits,
//! caches, security headers...) kept by the panel and copied onto routes.
//!
//! The gateway has no shared middleware objects: every route carries its
//! own `middlewares`, and the gateway runs them in a fixed order
//! (access checks first). A set is therefore a template. [`plan`] writes the set's
//! fields into the chosen routes of the running document (other fields of
//! each route stay); clients preview and apply the result with
//! `PUT /config` and its version as `base`, like every other change.
//! [`matches`] tells which routes currently carry a set unchanged.
//!
//! Credentials and identity (basic auth, API keys, JWT, introspection,
//! OIDC, LDAP, quotas) and the route-specific redirect are not allowed in a set:
//! they belong to one route and some hold secrets.

use ployrix_gateway_config::{GatewayConfig, Middlewares, unreadable};
use serde_json::{Map, Value};

/// Fields a set may carry, with their labels. Access checks (address
/// deny-list and allow-list, countries, networks, rate limit) run before anything else; the
/// gateway's order is fixed and a set cannot change it.
pub const FIELDS: [(&str, &str); 14] = [
    ("ip_denylist", "Client address deny-list"),
    ("ip_allowlist", "Client address allow-list"),
    ("countries", "Countries"),
    ("asn", "Networks (AS numbers)"),
    ("login_guard", "Login guard"),
    ("rate_limit", "Rate limit"),
    ("cache", "Response cache"),
    ("request_headers", "Request headers"),
    ("response_headers", "Response headers"),
    ("security_headers", "Security headers"),
    ("browser_cache", "Browser cache"),
    ("compress", "Compression"),
    ("errors", "Error pages"),
    ("cors", "CORS policy"),
];

/// Most sets a panel keeps.
pub const MAX_SETS: i64 = 200;
const MAX_DESCRIPTION: usize = 500;
const MAX_BYTES: usize = 64 * 1024;

/// Why a set or a plan is refused.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

fn refused(s: impl Into<String>) -> Refused {
    Refused(s.into())
}

/// A set's name: the gateway's identifier syntax.
pub fn check_name(name: &str) -> Result<(), Refused> {
    if ployrix_gateway_config::is_valid_id(name) {
        Ok(())
    } else {
        Err(refused(
            "name: lower-case letters, digits, '.', '_' and '-', starting with a letter or digit (at most 128)",
        ))
    }
}

/// Checks a set's description and middlewares and returns the middlewares
/// as they are stored: only the fields given, each one valid by the
/// gateway's own rules.
pub fn check(description: &str, middlewares: &Value) -> Result<Value, Refused> {
    if description.chars().count() > MAX_DESCRIPTION {
        return Err(refused("description: at most 500 characters"));
    }
    let Some(obj) = middlewares.as_object() else {
        return Err(refused("middlewares: an object of route middlewares"));
    };
    if obj.is_empty() {
        return Err(refused("middlewares: give at least one"));
    }
    let text = serde_json::to_vec(middlewares).map_err(|e| refused(e.to_string()))?;
    if text.len() > MAX_BYTES {
        return Err(refused("middlewares: too large (64 KiB at most)"));
    }
    for k in obj.keys() {
        if !FIELDS.iter().any(|(f, _)| f == k) {
            return Err(refused(format!(
                "middlewares.{k}: not allowed in a set (credentials, identity and redirects belong to one route)"
            )));
        }
    }
    let parsed: Middlewares = serde_json::from_slice(&text)
        .map_err(|e| refused(format!("middlewares: {}", unreadable(&e, &text))))?;
    GatewayConfig::validate_middlewares(&parsed).map_err(|e| refused(e.to_string()))?;
    // Stored as the gateway writes them (defaults filled in), limited to
    // the fields given, so comparing with a running route is exact.
    let full = serde_json::to_value(&parsed).map_err(|e| refused(e.to_string()))?;
    Ok(Value::Object(
        obj.keys()
            .map(|k| (k.clone(), full[k].clone()))
            .collect::<Map<String, Value>>(),
    ))
}

fn routes(doc: &Value) -> impl Iterator<Item = &Value> {
    doc["routes"].as_array().into_iter().flatten()
}

fn route_id(r: &Value) -> &str {
    r["id"].as_str().unwrap_or_default()
}

/// A route's middlewares as the gateway reads them (defaults filled in).
fn normalized(r: &Value) -> Option<Value> {
    let m: Middlewares =
        serde_json::from_value(r.get("middlewares").cloned().unwrap_or(Value::Null)).ok()?;
    serde_json::to_value(m).ok()
}

/// IDs of the routes of `doc` whose middlewares hold every field of `set`
/// with the same value.
pub fn matches(doc: &Value, set: &Value) -> Vec<String> {
    let Some(fields) = set.as_object() else {
        return Vec::new();
    };
    routes(doc)
        .filter(|r| normalized(r).is_some_and(|m| fields.iter().all(|(k, v)| m.get(k) == Some(v))))
        .map(|r| route_id(r).to_owned())
        .collect()
}

/// The running document with `set`'s fields written into each route of
/// `targets`, and a note per route that changes.
pub fn plan(
    doc: &Value,
    name: &str,
    set: &Value,
    targets: &[String],
) -> Result<crate::presets::Plan, Refused> {
    let Some(fields) = set.as_object() else {
        return Err(refused("the set has no middlewares"));
    };
    if targets.is_empty() {
        return Err(refused("routes: choose at least one route"));
    }
    let mut out = doc.clone();
    let mut notes = Vec::new();
    for id in targets {
        let Some(route) = out["routes"]
            .as_array_mut()
            .and_then(|a| a.iter_mut().find(|r| route_id(r) == id))
        else {
            return Err(refused(format!("routes: no route {id}")));
        };
        if route["action"]["type"] == "redirect_https" {
            return Err(refused(format!(
                "routes: {id} only redirects to HTTPS and takes no middlewares"
            )));
        }
        let before = normalized(route);
        let m = route
            .as_object_mut()
            .ok_or_else(|| refused(format!("routes: {id} is not an object")))?
            .entry("middlewares")
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(m) = m.as_object_mut() else {
            return Err(refused(format!("routes: {id} has unreadable middlewares")));
        };
        for (k, v) in fields {
            m.insert(k.clone(), v.clone());
        }
        let unchanged = before.is_some_and(|b| fields.iter().all(|(k, v)| b.get(k) == Some(v)));
        notes.push(if unchanged {
            format!("route {id} already carries set {name}")
        } else {
            let changed: Vec<&str> = FIELDS
                .iter()
                .filter(|(f, _)| fields.contains_key(*f))
                .map(|(_, label)| *label)
                .collect();
            format!("route {id}: {}", changed.join(", ").to_lowercase())
        });
    }
    Ok(crate::presets::Plan {
        document: out,
        notes,
    })
}

/// A stored set.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Set {
    pub name: String,
    pub description: String,
    pub middlewares: Value,
    pub updated_by: String,
    pub updated_at: i64,
}

impl crate::store::Store {
    pub async fn middleware_sets(&self) -> crate::store::Result<Vec<Set>> {
        let rows = sqlx::query_as::<_, (String, String, String, String, i64)>(
            "SELECT name, description, middlewares, updated_by, updated_at FROM middleware_sets ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(set_row).collect())
    }

    pub async fn middleware_set(&self, name: &str) -> crate::store::Result<Option<Set>> {
        let row = sqlx::query_as::<_, (String, String, String, String, i64)>(
            "SELECT name, description, middlewares, updated_by, updated_at FROM middleware_sets WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(set_row))
    }

    /// Creates or replaces a set; `false` when the panel already keeps
    /// [`MAX_SETS`] and this one is new.
    pub async fn put_middleware_set(
        &self,
        name: &str,
        description: &str,
        middlewares: &Value,
        by: &str,
    ) -> crate::store::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM middleware_sets WHERE name = ?")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM middleware_sets")
                .fetch_one(&mut *tx)
                .await?;
            if n >= MAX_SETS {
                return Ok(false);
            }
        }
        sqlx::query(
            "INSERT INTO middleware_sets (name, description, middlewares, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET description = excluded.description, middlewares = excluded.middlewares,
             updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        )
        .bind(name)
        .bind(description)
        .bind(middlewares.to_string())
        .bind(by)
        .bind(crate::store::now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// `false` when there was no such set.
    pub async fn delete_middleware_set(&self, name: &str) -> crate::store::Result<bool> {
        let r = sqlx::query("DELETE FROM middleware_sets WHERE name = ?")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }
}

fn set_row(
    (name, description, middlewares, updated_by, updated_at): (String, String, String, String, i64),
) -> Set {
    Set {
        name,
        description,
        // Written by `check`; an unreadable row shows as empty rather
        // than failing the list.
        middlewares: serde_json::from_str(&middlewares).unwrap_or(Value::Object(Map::new())),
        updated_by,
        updated_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:3000"}]}],
            "routes": [
                {"id": "a", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                 "action": {"type": "forward", "upstream": "app"},
                 "middlewares": {"basic_auth": [{"username": "x", "hash": "$2b$12$abcdefghijklmnopqrstuuJ3k0Zl6x8n7p4q2r1s0t9u8v7w6x5y4"}]}},
                {"id": "b", "tenant": "t", "listeners": ["web"], "hosts": ["b.test"],
                 "action": {"type": "forward", "upstream": "app"}},
                {"id": "c", "tenant": "t", "listeners": ["web"], "hosts": ["c.test"],
                 "action": {"type": "redirect_https"}}
            ]
        })
    }

    #[test]
    fn a_set_keeps_only_allowed_valid_fields() {
        let ok = check(
            "",
            &json!({"response_headers": {"x-frame-options": "DENY"}, "compress": true}),
        )
        .unwrap();
        assert_eq!(
            ok,
            json!({"response_headers": {"x-frame-options": "DENY"}, "compress": true})
        );
        for (bad, why) in [
            (json!({"basic_auth": []}), "not allowed"),
            (json!({"redirect": {"to": "https://x.test"}}), "not allowed"),
            (json!({"compres": true}), "not allowed"),
            (json!({}), "at least one"),
            (json!([1]), "an object"),
            (
                json!({"rate_limit": {"average": 0, "burst": 1}}),
                "rate_limit",
            ),
        ] {
            let e = check("", &bad).unwrap_err().0;
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(check_name("Bad Name").is_err());
        assert!(check_name("headers-strict").is_ok());
    }

    /// The answer can stand in the log of a pipeline, and what a header is
    /// set to can be a password.
    #[test]
    fn a_value_in_the_wrong_place_is_not_repeated() {
        for (wrong, place) in [
            (
                json!({"compress": true, "request_headers": "x-key: s3cret"}),
                "in request_headers",
            ),
            (
                json!({"request_headers": {"x-key": {"value": "s3cret"}}}),
                "in request_headers.x-key",
            ),
            (json!({"rate_limit": ["s3cret"]}), "in rate_limit"),
        ] {
            let e = check("", &wrong).unwrap_err().0;
            assert!(!e.contains("s3cret"), "{e}");
            assert!(e.starts_with("middlewares: "), "{e}");
            assert!(e.contains(place), "{e}");
        }
    }

    #[test]
    fn planning_writes_the_set_and_keeps_the_rest() {
        let set = check(
            "",
            &json!({"compress": true, "response_headers": {"x-a": "1"}}),
        )
        .unwrap();
        let p = plan(&doc(), "s", &set, &["a".into(), "b".into()]).unwrap();
        let routes = p.document["routes"].as_array().unwrap();
        assert_eq!(routes[0]["middlewares"]["compress"], true);
        assert_eq!(
            routes[0]["middlewares"]["basic_auth"][0]["username"], "x",
            "kept"
        );
        assert_eq!(routes[1]["middlewares"]["response_headers"]["x-a"], "1");
        GatewayConfig::from_json(p.document.to_string().as_bytes()).expect("valid document");
        assert_eq!(matches(&p.document, &set), vec!["a", "b"]);
        assert!(matches(&doc(), &set).is_empty());
        // Applying again changes nothing and says so.
        let again = plan(&p.document, "s", &set, &["a".into()]).unwrap();
        assert!(
            again.notes[0].contains("already carries"),
            "{:?}",
            again.notes
        );
        // A redirect-only route, an unknown route and no route are refused.
        assert!(plan(&doc(), "s", &set, &["c".into()]).is_err());
        assert!(plan(&doc(), "s", &set, &["zz".into()]).is_err());
        assert!(plan(&doc(), "s", &set, &[]).is_err());
    }
}
