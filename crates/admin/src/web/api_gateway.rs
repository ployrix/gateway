//! API Gateway consumers and their API keys in the panel (ADR G0011).
//!
//! Every change is a new configuration version made from the current one
//! (under the apply lock, conditional on `base`, guarded, validated by the
//! gateway's own rules) and audited with key ids, never secrets. A key's
//! secret exists only in the answer that issued it: the document keeps
//! `sha256:` of the key, and listings here leave even that out.
//!
//! Reading (Read permission): analytics, quota usage and provider states
//! are relayed from the gateway's admin API with validated parameters.

use super::api::{apply_error, guarded, relay};
use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::rbac::Permission;
use crate::store::now;
use crate::versions::{self, ApplyError};
use actix_web::{HttpResponse, web};
use ployrix_gateway_config::RateLimit;
use ployrix_gateway_config::api_gateway::{
    API_KEY_HASH_PREFIX, API_KEY_PREFIX, ApiKey, Consumer, JwtSubject, Quota,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/api-gateway")
            .route("/consumers", web::get().to(list))
            .route("/consumers", web::post().to(create))
            .route("/consumers/{id}", web::patch().to(update))
            .route("/consumers/{id}", web::delete().to(delete))
            .route("/consumers/{id}/keys", web::post().to(issue))
            .route("/consumers/{id}/keys/{key}", web::patch().to(update_key))
            .route("/consumers/{id}/keys/{key}/rotate", web::post().to(rotate))
            .route("/consumers/{id}/keys/{key}/revoke", web::post().to(revoke))
            .route("/analytics", web::get().to(analytics))
            .route("/quotas", web::get().to(quotas))
            .route("/providers", web::get().to(providers)),
    );
}

/// A new key: `pgk_<8 random bytes>_<32 random bytes>` in hex, and the
/// digest the document stores.
struct NewKey {
    id: String,
    secret: String,
    hash: String,
}

impl NewKey {
    fn generate() -> ApiResult<Self> {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).map_err(|_| ApiError::new(500, "no random numbers"))?;
        let id = hex::encode(id);
        let tail = ployrix_security::random_token()
            .map_err(|_| ApiError::new(500, "no random numbers"))?;
        let secret = format!("{API_KEY_PREFIX}{id}_{tail}");
        let hash = format!(
            "{API_KEY_HASH_PREFIX}{}",
            ployrix_security::token_hash(&secret)
        );
        Ok(Self { id, secret, hash })
    }
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn unix_now() -> u64 {
    u64::try_from(now()).unwrap_or(0)
}

/// A consumer as listed: keys by id and prefix with their state, never a
/// digest.
fn public(c: &Consumer, at: u64) -> Value {
    let keys: Vec<Value> = c
        .api_keys
        .iter()
        .map(|k| {
            let state = if k.revoked {
                "revoked"
            } else if k.active_at(at) {
                "active"
            } else {
                "expired"
            };
            json!({
                "id": k.id,
                "prefix": format!("{API_KEY_PREFIX}{}", k.id),
                "scopes": k.scopes,
                "label": k.label,
                "created_at": k.created_at,
                "expires_at": k.expires_at,
                "state": state,
                "quota": k.quota,
            })
        })
        .collect();
    json!({
        "id": c.id, "name": c.name, "tags": c.tags, "enabled": c.enabled,
        "api_keys": keys, "jwt_subjects": c.jwt_subjects,
        "quota": c.quota, "rate_limit": c.rate_limit,
    })
}

/// The consumers of a document (an absent section is none).
fn consumers_of(doc: &Value) -> ApiResult<Vec<Consumer>> {
    match doc.get("api_gateway").and_then(|g| g.get("consumers")) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            ApiError::new(
                422,
                format!("the current configuration's consumers are unreadable: {e}"),
            )
        }),
    }
}

/// `GET /api-gateway/consumers`: from the current version, for readers.
async fn list(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let id = versions::adopt_running(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?;
    let doc: Value = match id {
        Some(id) => st
            .store
            .version_document(id)
            .await?
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or(Value::Null),
        None => Value::Null,
    };
    let at = unix_now();
    let list: Vec<Value> = consumers_of(&doc)?.iter().map(|c| public(c, at)).collect();
    Ok(HttpResponse::Ok().json(json!({"version": id, "consumers": list})))
}

/// What a change did, for the answer and the audit row.
struct Done {
    action: &'static str,
    target: String,
    detail: Value,
    body: Value,
}

/// Runs `edit` on the current version's consumers and applies the result
/// as a new version. Every outcome is audited: `action` on success,
/// `api_gateway.change_refused` / `_conflict` / `_failed` otherwise.
async fn change(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    target: &str,
    edit: impl FnOnce(&mut Vec<Consumer>) -> ApiResult<Done>,
) -> ApiResult<HttpResponse> {
    let result = change_inner(st, a, base, edit).await;
    let (action, target, detail, answer) = match result {
        Ok(d) => {
            let ok = HttpResponse::Ok().json(&d.body);
            (Some(d.action), d.target, d.detail, Ok(ok))
        }
        Err(e) => {
            let action = match e.status.as_u16() {
                400 | 403 | 404 | 422 => Some("api_gateway.change_refused"),
                409 => Some("api_gateway.change_conflict"),
                s if s >= 500 => Some("api_gateway.change_failed"),
                _ => None,
            };
            let detail = json!({"status": e.status.as_u16(), "error": e.message});
            (action, target.to_owned(), detail, Err(e))
        }
    };
    if let Some(action) = action {
        st.store
            .audit_best_effort(&a.name(), action, &target, detail, &a.ip)
            .await;
    }
    answer
}

async fn change_inner(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    edit: impl FnOnce(&mut Vec<Consumer>) -> ApiResult<Done>,
) -> ApiResult<Done> {
    a.need(Permission::ConfigWrite)?;
    let _one_at_a_time = st.store.lock_apply().await;
    let current = versions::adopt_running_locked(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?;
    if let Some(b) = base
        && Some(b) != current
    {
        return Err(apply_error(ApplyError::Conflict {
            current: current.unwrap_or(0),
        }));
    }
    let Some(current) = current else {
        return Err(ApiError::new(
            409,
            "the gateway has no configuration yet; apply one first",
        ));
    };
    let text = st
        .store
        .version_document(current)
        .await?
        .ok_or_else(|| ApiError::new(409, "the current version is gone; reload"))?;
    let mut doc: Value = serde_json::from_str(&text)
        .map_err(|e| ApiError::new(500, format!("the stored version is unreadable: {e}")))?;
    let mut consumers = consumers_of(&doc)?;
    let mut done = edit(&mut consumers)?;

    // Only `consumers` is rewritten: providers stay byte for byte as the
    // owner wrote them.
    let Some(obj) = doc.as_object_mut() else {
        return Err(ApiError::new(500, "the stored version is not an object"));
    };
    let section = obj.entry("api_gateway").or_insert_with(|| json!({}));
    let Some(section) = section.as_object_mut() else {
        return Err(ApiError::new(422, "api_gateway is not an object"));
    };
    if consumers.is_empty() {
        section.remove("consumers");
    } else {
        section.insert(
            "consumers".into(),
            serde_json::to_value(&consumers).map_err(|e| ApiError::bad(e.to_string()))?,
        );
    }
    // An empty section stays: routes may use the middlewares without any
    // consumer yet (JWT subjects need none), and the section is required.

    let new_text = serde_json::to_string_pretty(&doc).map_err(|e| ApiError::bad(e.to_string()))?;
    if let Err(e) = versions::read(&new_text).await {
        return Err(ApiError::new(422, e.to_string()));
    }
    guarded(st, a, &std::sync::Arc::new(doc)).await?;
    let note = format!("{} {}", done.action, done.target);
    let version = versions::apply_locked(
        &st.store,
        &st.gateway,
        &new_text,
        Some(current),
        &a.name(),
        &note,
    )
    .await
    .map_err(apply_error)?;
    if let Some(o) = done.body.as_object_mut() {
        o.insert("version".into(), json!(version));
    }
    if let Some(o) = done.detail.as_object_mut() {
        o.insert("version".into(), json!(version));
    }
    Ok(done)
}

fn find<'a>(consumers: &'a mut [Consumer], id: &str) -> ApiResult<&'a mut Consumer> {
    consumers
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| ApiError::new(404, "no such consumer"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    id: String,
    name: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    jwt_subjects: Vec<JwtSubject>,
    #[serde(default)]
    quota: Option<Quota>,
    #[serde(default)]
    rate_limit: Option<RateLimit>,
    base: Option<i64>,
}

/// A field that may be absent (unchanged), `null` (cleared) or a value.
fn some<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

fn yes() -> bool {
    true
}

/// `POST /api-gateway/consumers` (ConfigWrite).
async fn create(st: Shared, a: Actor, body: web::Json<Create>) -> ApiResult<HttpResponse> {
    let b = body.into_inner();
    let target = format!("consumer {}", b.id);
    change(&st, &a, b.base, &target, move |cs| {
        if cs.iter().any(|c| c.id == b.id) {
            return Err(ApiError::new(409, "a consumer with this id exists"));
        }
        let c = Consumer {
            id: b.id,
            name: b.name,
            tenant: b.tenant,
            tags: b.tags,
            enabled: b.enabled,
            api_keys: Vec::new(),
            jwt_subjects: b.jwt_subjects,
            quota: b.quota,
            rate_limit: b.rate_limit,
        };
        let body = json!({"consumer": public(&c, unix_now())});
        let target = format!("consumer {}", c.id);
        cs.push(c);
        Ok(Done {
            action: "api_gateway.consumer_created",
            target,
            detail: json!({}),
            body,
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    name: Option<String>,
    tags: Option<Vec<String>>,
    enabled: Option<bool>,
    jwt_subjects: Option<Vec<JwtSubject>>,
    /// `null` removes the consumer's quota.
    #[serde(default, deserialize_with = "some")]
    quota: Option<Option<Quota>>,
    /// `null` removes the consumer's rate limit.
    #[serde(default, deserialize_with = "some")]
    rate_limit: Option<Option<RateLimit>>,
    base: Option<i64>,
}

/// `PATCH /api-gateway/consumers/{id}` (ConfigWrite): name, tags,
/// enabled (a disabled consumer's keys and tokens are refused), subjects,
/// quota and rate limit.
async fn update(
    st: Shared,
    a: Actor,
    id: web::Path<String>,
    body: web::Json<Update>,
) -> ApiResult<HttpResponse> {
    let id = id.into_inner();
    let b = body.into_inner();
    let target = format!("consumer {id}");
    change(&st, &a, b.base, &target, move |cs| {
        let c = find(cs, &id)?;
        let mut fields = Vec::new();
        if let Some(n) = b.name {
            c.name = n;
            fields.push("name");
        }
        if let Some(t) = b.tags {
            c.tags = t;
            fields.push("tags");
        }
        if let Some(e) = b.enabled {
            c.enabled = e;
            fields.push("enabled");
        }
        if let Some(s) = b.jwt_subjects {
            c.jwt_subjects = s;
            fields.push("jwt_subjects");
        }
        if let Some(q) = b.quota {
            c.quota = q;
            fields.push("quota");
        }
        if let Some(r) = b.rate_limit {
            c.rate_limit = r;
            fields.push("rate_limit");
        }
        Ok(Done {
            action: "api_gateway.consumer_updated",
            target: format!("consumer {id}"),
            detail: json!({"fields": fields, "enabled": c.enabled,
                           "quota": c.quota, "rate_limit": c.rate_limit}),
            body: json!({"consumer": public(c, unix_now())}),
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaseQuery {
    base: Option<i64>,
}

/// `DELETE /api-gateway/consumers/{id}` (ConfigWrite): the consumer and
/// all its keys.
async fn delete(
    st: Shared,
    a: Actor,
    id: web::Path<String>,
    q: web::Query<BaseQuery>,
) -> ApiResult<HttpResponse> {
    let id = id.into_inner();
    let target = format!("consumer {id}");
    change(&st, &a, q.base, &target, move |cs| {
        let at = cs
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| ApiError::new(404, "no such consumer"))?;
        let c = cs.remove(at);
        let keys: Vec<&str> = c.api_keys.iter().map(|k| k.id.as_str()).collect();
        Ok(Done {
            action: "api_gateway.consumer_deleted",
            target: format!("consumer {id}"),
            detail: json!({"keys": keys}),
            body: json!({"deleted": id}),
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    #[serde(default)]
    scopes: Vec<String>,
    label: Option<String>,
    /// Unix seconds; none = until revoked.
    expires_at: Option<u64>,
    /// The key's own quota (besides its consumer's).
    #[serde(default)]
    quota: Option<Quota>,
    base: Option<i64>,
}

/// `POST /api-gateway/consumers/{id}/keys` (ConfigWrite): a new key. The
/// answer is the only place its secret ever appears.
async fn issue(
    st: Shared,
    a: Actor,
    id: web::Path<String>,
    body: web::Json<Issue>,
) -> ApiResult<HttpResponse> {
    let id = id.into_inner();
    let b = body.into_inner();
    let target = format!("consumer {id}");
    let key = NewKey::generate()?;
    change(&st, &a, b.base, &target, move |cs| {
        let c = find(cs, &id)?;
        let at = unix_now();
        if b.expires_at.is_some_and(|e| e <= at) {
            return Err(ApiError::bad("expires_at is in the past"));
        }
        c.api_keys.push(ApiKey {
            id: key.id.clone(),
            hash: key.hash,
            scopes: b.scopes.clone(),
            label: b.label,
            created_at: Some(at),
            expires_at: b.expires_at,
            revoked: false,
            quota: b.quota,
        });
        Ok(Done {
            action: "api_gateway.key_issued",
            target: format!("consumer {id}"),
            detail: json!({"key": key.id, "scopes": b.scopes, "expires_at": b.expires_at,
                           "quota": b.quota}),
            body: json!({"consumer": id, "id": key.id, "key": key.secret,
                         "scopes": b.scopes, "expires_at": b.expires_at, "quota": b.quota,
                         "notice": "store this key now; it is not shown again"}),
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    /// How long the old key stays valid (default a day; 0 revokes it now).
    overlap_seconds: Option<u64>,
    base: Option<i64>,
}

/// Longest overlap of a rotation: 30 days.
const MAX_OVERLAP: u64 = 30 * 86_400;

/// `POST /api-gateway/consumers/{id}/keys/{key}/rotate` (ConfigWrite): a
/// new key with the old one's scopes and label; the old key ends after
/// the overlap (never later than it would have).
async fn rotate(
    st: Shared,
    a: Actor,
    path: web::Path<(String, String)>,
    body: web::Json<Rotate>,
) -> ApiResult<HttpResponse> {
    let (id, old) = path.into_inner();
    let b = body.into_inner();
    let overlap = b.overlap_seconds.unwrap_or(86_400);
    let target = format!("consumer {id}");
    if overlap > MAX_OVERLAP {
        let e = ApiError::bad("overlap_seconds is at most 30 days");
        st.store
            .audit_best_effort(
                &a.name(),
                "api_gateway.change_refused",
                &target,
                json!({"status": 400, "error": e.message}),
                &a.ip,
            )
            .await;
        return Err(e);
    }
    let key = NewKey::generate()?;
    change(&st, &a, b.base, &target, move |cs| {
        let c = find(cs, &id)?;
        let at = unix_now();
        let k = c
            .api_keys
            .iter_mut()
            .find(|k| k.id == old)
            .ok_or_else(|| ApiError::new(404, "no such key"))?;
        if !k.active_at(at) {
            return Err(ApiError::new(422, "only an active key can be rotated"));
        }
        let (scopes, label, expires_at, quota) =
            (k.scopes.clone(), k.label.clone(), k.expires_at, k.quota);
        if overlap == 0 {
            k.revoked = true;
        } else {
            let end = at.saturating_add(overlap);
            k.expires_at = Some(k.expires_at.map_or(end, |e| e.min(end)));
        }
        let old_ends = if k.revoked { Some(at) } else { k.expires_at };
        c.api_keys.push(ApiKey {
            id: key.id.clone(),
            hash: key.hash,
            scopes: scopes.clone(),
            label,
            created_at: Some(at),
            expires_at,
            revoked: false,
            quota,
        });
        Ok(Done {
            action: "api_gateway.key_rotated",
            target: format!("consumer {id}"),
            detail: json!({"old": old, "new": key.id, "old_ends_at": old_ends}),
            body: json!({"consumer": id, "id": key.id, "key": key.secret,
                         "scopes": scopes, "replaces": old, "old_ends_at": old_ends,
                         "notice": "store this key now; it is not shown again"}),
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    base: Option<i64>,
}

/// `POST /api-gateway/consumers/{id}/keys/{key}/revoke` (ConfigWrite).
async fn revoke(
    st: Shared,
    a: Actor,
    path: web::Path<(String, String)>,
    body: Option<web::Json<Revoke>>,
) -> ApiResult<HttpResponse> {
    let (id, key) = path.into_inner();
    let base = body.and_then(|b| b.base);
    let target = format!("consumer {id}");
    change(&st, &a, base, &target, move |cs| {
        let c = find(cs, &id)?;
        let k = c
            .api_keys
            .iter_mut()
            .find(|k| k.id == key)
            .ok_or_else(|| ApiError::new(404, "no such key"))?;
        let was = k.revoked;
        k.revoked = true;
        Ok(Done {
            action: "api_gateway.key_revoked",
            target: format!("consumer {id}"),
            detail: json!({"key": key, "already": was}),
            body: json!({"consumer": id, "id": key, "state": "revoked"}),
        })
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateKey {
    /// `null` removes the key's quota.
    #[serde(default, deserialize_with = "some")]
    quota: Option<Option<Quota>>,
    #[serde(default, deserialize_with = "some")]
    label: Option<Option<String>>,
    base: Option<i64>,
}

/// `PATCH /api-gateway/consumers/{id}/keys/{key}` (ConfigWrite): the key's
/// quota and label (scopes and expiry change by rotating).
async fn update_key(
    st: Shared,
    a: Actor,
    path: web::Path<(String, String)>,
    body: web::Json<UpdateKey>,
) -> ApiResult<HttpResponse> {
    let (id, key) = path.into_inner();
    let b = body.into_inner();
    let target = format!("consumer {id}");
    change(&st, &a, b.base, &target, move |cs| {
        let c = find(cs, &id)?;
        let k = c
            .api_keys
            .iter_mut()
            .find(|k| k.id == key)
            .ok_or_else(|| ApiError::new(404, "no such key"))?;
        let mut fields = Vec::new();
        if let Some(q) = b.quota {
            k.quota = q;
            fields.push("quota");
        }
        if let Some(l) = b.label {
            k.label = l;
            fields.push("label");
        }
        let quota = k.quota;
        Ok(Done {
            action: "api_gateway.key_updated",
            target: format!("consumer {id}"),
            detail: json!({"key": key, "fields": fields, "quota": quota}),
            body: json!({"consumer": public(c, unix_now())}),
        })
    })
    .await
}

/// A query value passed on to the gateway: printable, bounded, and
/// percent-encoded here.
fn encode_param(name: &str, v: &str) -> ApiResult<String> {
    if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) {
        return Err(ApiError::bad(format!(
            "{name}: 1 to 256 printable characters"
        )));
    }
    let mut out = format!("{name}=");
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyticsQuery {
    window: Option<String>,
    route: Option<String>,
    consumer: Option<String>,
    limit: Option<u32>,
}

/// `GET /api-gateway/analytics?window=1h|24h&route=&consumer=&limit=`
/// (Read): requests, errors, status classes and latency per route,
/// consumer and key over the last hour (minute buckets) or day (hour
/// buckets), from the gateway's memory.
async fn analytics(st: Shared, a: Actor, q: web::Query<AnalyticsQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let q = q.into_inner();
    let mut params = Vec::new();
    match q.window.as_deref() {
        None => {}
        Some(w @ ("1h" | "24h")) => params.push(format!("window={w}")),
        Some(_) => return Err(ApiError::bad("window: 1h or 24h")),
    }
    if let Some(r) = &q.route {
        params.push(encode_param("route", r)?);
    }
    if let Some(c) = &q.consumer {
        params.push(encode_param("consumer", c)?);
    }
    if let Some(l) = q.limit {
        if !(1..=500).contains(&l) {
            return Err(ApiError::bad("limit: 1 to 500"));
        }
        params.push(format!("limit={l}"));
    }
    let path = if params.is_empty() {
        "/api-gateway/analytics".to_owned()
    } else {
        format!("/api-gateway/analytics?{}", params.join("&"))
    };
    relay(st.gateway.get(&path).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaQuery {
    consumer: Option<String>,
}

/// `GET /api-gateway/quotas[?consumer=]` (Read): each consumer's, key's
/// and route's quota windows with their use.
async fn quotas(st: Shared, a: Actor, q: web::Query<QuotaQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let path = match &q.consumer {
        Some(c) => format!("/api-gateway/quotas?{}", encode_param("consumer", c)?),
        None => "/api-gateway/quotas".to_owned(),
    };
    relay(st.gateway.get(&path).await)
}

/// `GET /api-gateway/providers` (Read): JWT providers, introspection
/// providers, OIDC clients and LDAP directories with their state (no
/// secret). Only owners read where a secret file is that cannot be read.
async fn providers(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut answer = st.gateway.get("/api-gateway/providers").await;
    super::for_reader(&a, &mut answer);
    relay(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(encode_param("consumer", "acme").unwrap(), "consumer=acme");
        assert_eq!(
            encode_param("consumer", "jwt:idp:a b&c=d").unwrap(),
            "consumer=jwt%3Aidp%3Aa%20b%26c%3Dd"
        );
        assert!(encode_param("route", "").is_err());
        assert!(encode_param("route", "a\nb").is_err());
        assert!(encode_param("route", &"x".repeat(257)).is_err());
    }

    #[test]
    fn patch_fields_tell_absent_from_null() {
        let b: Update = serde_json::from_str(r#"{"quota": null}"#).unwrap();
        assert_eq!(b.quota, Some(None));
        assert!(b.rate_limit.is_none());
        let b: Update = serde_json::from_str(r#"{"quota": {"per_day": 5}}"#).unwrap();
        assert_eq!(b.quota.flatten().and_then(|q| q.per_day), Some(5));
        let b: Update = serde_json::from_str("{}").unwrap();
        assert!(b.quota.is_none());
    }
}
