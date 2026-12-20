//! The AI Gateway in the panel (ADR G0012): providers, models, prices and
//! budgets of the `ai_gateway` section, and the gateway's usage, spend
//! and provider state.
//!
//! Every change is a new configuration version made from the current one
//! (under the apply lock, conditional on `base`, guarded, validated by the
//! gateway's own rules) and audited. Providers are the owner's (they name
//! key files and endpoints the gateway calls, see `guard.rs`); the key
//! itself never passes through the panel: the document names a file.
//!
//! Reading (Read permission): the section, usage, budgets and provider
//! states. The connection test (ConfigWrite, audited) lists the provider's
//! models, which is free for every supported kind.

use super::api::{apply_error, guarded, relay};
use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::rbac::Permission;
use crate::versions::{self, ApplyError};
use actix_web::{HttpResponse, web};
use ployrix_gateway_config::GatewayConfig;
use ployrix_gateway_config::ai_gateway::{AiBudget, AiModel, AiProvider, ModelPricing};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/ai-gateway")
            .route("", web::get().to(section))
            .route("/providers/state", web::get().to(provider_state))
            .route("/providers/{id}/test", web::post().to(test))
            .route("/providers/{id}", web::put().to(put_provider))
            .route("/providers/{id}", web::delete().to(delete_provider))
            .route("/models/{name:.+}", web::put().to(put_model))
            .route("/models/{name:.+}", web::delete().to(delete_model))
            .route("/pricing", web::put().to(put_pricing))
            .route("/pricing", web::delete().to(delete_pricing))
            .route("/budgets/{id}", web::put().to(put_budget))
            .route("/budgets/{id}", web::delete().to(delete_budget))
            .route("/usage", web::get().to(usage))
            .route("/budgets", web::get().to(budgets)),
    );
}

/// What a change did (for the answer and the audit log).
struct Done {
    action: &'static str,
    target: String,
    body: Value,
}

/// A list of the section by name.
#[derive(Clone, Copy)]
enum List {
    Providers,
    Models,
    Pricing,
    Budgets,
}

impl List {
    fn key(self) -> &'static str {
        match self {
            Self::Providers => "providers",
            Self::Models => "models",
            Self::Pricing => "pricing",
            Self::Budgets => "budgets",
        }
    }
}

/// Runs `edit` on one list of the current version's `ai_gateway` section
/// and applies the result as a new version. Every outcome is audited.
async fn change<T: DeserializeOwned + serde::Serialize>(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    list: List,
    target: &str,
    edit: impl FnOnce(&mut Vec<T>) -> ApiResult<Done>,
) -> ApiResult<HttpResponse> {
    let result = change_inner(st, a, base, list, edit).await;
    let (action, target, detail, answer) = match result {
        Ok((d, version)) => {
            let mut body = d.body;
            if let Some(o) = body.as_object_mut() {
                o.insert("version".into(), json!(version));
            }
            let ok = HttpResponse::Ok().json(&body);
            (
                Some(d.action),
                d.target,
                json!({"version": version}),
                Ok(ok),
            )
        }
        Err(e) => {
            let action = match e.status.as_u16() {
                400 | 403 | 404 | 422 => Some("ai_gateway.change_refused"),
                409 => Some("ai_gateway.change_conflict"),
                s if s >= 500 => Some("ai_gateway.change_failed"),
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

async fn change_inner<T: DeserializeOwned + serde::Serialize>(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    list: List,
    edit: impl FnOnce(&mut Vec<T>) -> ApiResult<Done>,
) -> ApiResult<(Done, i64)> {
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
    let Some(obj) = doc.as_object_mut() else {
        return Err(ApiError::new(500, "the stored version is not an object"));
    };
    let section = obj.entry("ai_gateway").or_insert_with(|| json!({}));
    let Some(section) = section.as_object_mut() else {
        return Err(ApiError::new(422, "ai_gateway is not an object"));
    };
    let mut items: Vec<T> = match section.get(list.key()) {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            ApiError::new(
                422,
                format!("the current ai_gateway.{} is unreadable: {e}", list.key()),
            )
        })?,
    };
    let done = edit(&mut items)?;
    // Only this list is rewritten; the rest stays as it was written.
    if items.is_empty() {
        section.remove(list.key());
    } else {
        section.insert(
            list.key().into(),
            serde_json::to_value(&items).map_err(|e| ApiError::bad(e.to_string()))?,
        );
    }
    let new_text = serde_json::to_string_pretty(&doc).map_err(|e| ApiError::bad(e.to_string()))?;
    if let Err(e) = GatewayConfig::from_json(new_text.as_bytes()) {
        return Err(ApiError::new(422, e.to_string()));
    }
    guarded(st, a, &doc).await?;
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
    Ok((done, version))
}

/// Upserts `item` (matched by `same`); `created` says which it was.
fn upsert<T>(items: &mut Vec<T>, item: T, same: impl Fn(&T) -> bool) -> bool {
    match items.iter_mut().find(|i| same(i)) {
        Some(slot) => {
            *slot = item;
            false
        }
        None => {
            items.push(item);
            true
        }
    }
}

fn remove<T>(items: &mut Vec<T>, same: impl Fn(&T) -> bool, what: &str) -> ApiResult<()> {
    let before = items.len();
    items.retain(|i| !same(i));
    if items.len() == before {
        return Err(ApiError::new(404, format!("no such {what}")));
    }
    Ok(())
}

/// A body with the item and the version it was based on. `base` is taken
/// out first and the rest read strictly, so an unknown field is refused
/// (with `#[serde(flatten)]` it would be ignored).
struct Put<T> {
    item: T,
    base: Option<i64>,
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Put<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let mut v = serde_json::Map::<String, Value>::deserialize(d)?;
        let base = match v.remove("base") {
            None | Some(Value::Null) => None,
            Some(b) => Some(
                b.as_i64()
                    .ok_or_else(|| D::Error::custom("base: a version number"))?,
            ),
        };
        let item = serde_json::from_value(Value::Object(v)).map_err(D::Error::custom)?;
        Ok(Self { item, base })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Base {
    base: Option<i64>,
}

/// The path id must be the body's (`id` / `name`), when the body has one.
fn same_id(path: &str, body: &str, what: &str) -> ApiResult<()> {
    if path == body {
        Ok(())
    } else {
        Err(ApiError::bad(format!(
            "the {what} in the path and in the body differ"
        )))
    }
}

/// `GET /ai-gateway` (Read): the current version's section. No key is ever
/// read by the panel. Providers are the owner's: others see whether a key
/// file is set (`api_key_file_set`), not its path, and only the scheme and
/// host of `base_url`.
async fn section(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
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
    let mut section = doc.get("ai_gateway").cloned().unwrap_or(Value::Null);
    if !a.is_owner()
        && let Some(list) = section.get_mut("providers").and_then(Value::as_array_mut)
    {
        list.iter_mut().for_each(redact_provider);
    }
    Ok(HttpResponse::Ok().json(json!({"version": id, "ai_gateway": section})))
}

/// A provider as non-owners see it: no key file path, `base_url` cut to
/// its scheme and host.
fn redact_provider(p: &mut Value) {
    let Some(o) = p.as_object_mut() else { return };
    if o.remove("api_key_file").is_some() {
        o.insert("api_key_file_set".into(), json!(true));
    }
    if let Some(url) = o.get("base_url").and_then(Value::as_str) {
        let cut = url_origin(url);
        o.insert("base_url".into(), json!(cut));
    }
}

/// `scheme://host[:port]` of a URL (its path, query and any user part
/// left out).
fn url_origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if scheme.is_empty() {
        host.to_owned()
    } else {
        format!("{scheme}://{host}")
    }
}

/// `PUT /ai-gateway/providers/{id}` (ConfigWrite; owner only, see guard).
async fn put_provider(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    body: web::Json<Put<AiProvider>>,
) -> ApiResult<HttpResponse> {
    let id = path.into_inner();
    let b = body.into_inner();
    let target = format!("provider {id}");
    change(
        &st,
        &a,
        b.base,
        List::Providers,
        &target,
        move |list: &mut Vec<AiProvider>| {
            same_id(&id, &b.item.id, "provider id")?;
            let created = upsert(list, b.item.clone(), |p| p.id == id);
            Ok(Done {
                action: if created {
                    "ai_gateway.provider_created"
                } else {
                    "ai_gateway.provider_updated"
                },
                target: format!("provider {id}"),
                body: json!({"provider": b.item}),
            })
        },
    )
    .await
}

async fn delete_provider(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    q: web::Query<Base>,
) -> ApiResult<HttpResponse> {
    let id = path.into_inner();
    let target = format!("provider {id}");
    change(
        &st,
        &a,
        q.base,
        List::Providers,
        &target,
        move |list: &mut Vec<AiProvider>| {
            remove(list, |p| p.id == id, "provider")?;
            Ok(Done {
                action: "ai_gateway.provider_deleted",
                target: format!("provider {id}"),
                body: json!({"deleted": id}),
            })
        },
    )
    .await
}

/// `PUT /ai-gateway/models/{name}` (ConfigWrite).
async fn put_model(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    body: web::Json<Put<AiModel>>,
) -> ApiResult<HttpResponse> {
    let name = path.into_inner();
    let b = body.into_inner();
    let target = format!("model {name}");
    change(
        &st,
        &a,
        b.base,
        List::Models,
        &target,
        move |list: &mut Vec<AiModel>| {
            same_id(&name, &b.item.name, "model name")?;
            let created = upsert(list, b.item.clone(), |m| m.name == name);
            Ok(Done {
                action: if created {
                    "ai_gateway.model_created"
                } else {
                    "ai_gateway.model_updated"
                },
                target: format!("model {name}"),
                body: json!({"model": b.item}),
            })
        },
    )
    .await
}

async fn delete_model(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    q: web::Query<Base>,
) -> ApiResult<HttpResponse> {
    let name = path.into_inner();
    let target = format!("model {name}");
    change(
        &st,
        &a,
        q.base,
        List::Models,
        &target,
        move |list: &mut Vec<AiModel>| {
            remove(list, |m| m.name == name, "model")?;
            Ok(Done {
                action: "ai_gateway.model_deleted",
                target: format!("model {name}"),
                body: json!({"deleted": name}),
            })
        },
    )
    .await
}

/// `PUT /ai-gateway/pricing` (ConfigWrite): one (provider, model)'s price
/// history, replaced as a whole (a new price is a new version with a
/// later `since`, so past calls keep their price).
async fn put_pricing(
    st: Shared,
    a: Actor,
    body: web::Json<Put<ModelPricing>>,
) -> ApiResult<HttpResponse> {
    let b = body.into_inner();
    let target = format!("pricing {}/{}", b.item.provider, b.item.model);
    change(
        &st,
        &a,
        b.base,
        List::Pricing,
        &target,
        move |list: &mut Vec<ModelPricing>| {
            let item = b.item;
            let target = format!("pricing {}/{}", item.provider, item.model);
            let created = upsert(list, item.clone(), |p| {
                p.provider == item.provider && p.model == item.model
            });
            Ok(Done {
                action: if created {
                    "ai_gateway.pricing_created"
                } else {
                    "ai_gateway.pricing_updated"
                },
                target,
                body: json!({"pricing": item}),
            })
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PricingKey {
    provider: String,
    model: String,
    base: Option<i64>,
}

/// `DELETE /ai-gateway/pricing?provider=&model=` (ConfigWrite).
async fn delete_pricing(
    st: Shared,
    a: Actor,
    q: web::Query<PricingKey>,
) -> ApiResult<HttpResponse> {
    let q = q.into_inner();
    let target = format!("pricing {}/{}", q.provider, q.model);
    change(
        &st,
        &a,
        q.base,
        List::Pricing,
        &target,
        move |list: &mut Vec<ModelPricing>| {
            remove(
                list,
                |p| p.provider == q.provider && p.model == q.model,
                "price table",
            )?;
            Ok(Done {
                action: "ai_gateway.pricing_deleted",
                target: format!("pricing {}/{}", q.provider, q.model),
                body: json!({"deleted": {"provider": q.provider, "model": q.model}}),
            })
        },
    )
    .await
}

/// `PUT /ai-gateway/budgets/{id}` (ConfigWrite).
async fn put_budget(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    body: web::Json<Put<AiBudget>>,
) -> ApiResult<HttpResponse> {
    let id = path.into_inner();
    let b = body.into_inner();
    let target = format!("budget {id}");
    change(
        &st,
        &a,
        b.base,
        List::Budgets,
        &target,
        move |list: &mut Vec<AiBudget>| {
            same_id(&id, &b.item.id, "budget id")?;
            let created = upsert(list, b.item.clone(), |x| x.id == id);
            Ok(Done {
                action: if created {
                    "ai_gateway.budget_created"
                } else {
                    "ai_gateway.budget_updated"
                },
                target: format!("budget {id}"),
                body: json!({"budget": b.item}),
            })
        },
    )
    .await
}

async fn delete_budget(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    q: web::Query<Base>,
) -> ApiResult<HttpResponse> {
    let id = path.into_inner();
    let target = format!("budget {id}");
    change(
        &st,
        &a,
        q.base,
        List::Budgets,
        &target,
        move |list: &mut Vec<AiBudget>| {
            remove(list, |x| x.id == id, "budget")?;
            Ok(Done {
                action: "ai_gateway.budget_deleted",
                target: format!("budget {id}"),
                body: json!({"deleted": id}),
            })
        },
    )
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
struct UsageQuery {
    window: Option<String>,
    group_by: Option<String>,
    tenant: Option<String>,
    consumer: Option<String>,
    limit: Option<u32>,
}

/// `GET /ai-gateway/usage` (Read): tokens, requests and estimated cost
/// by model, provider, upstream model, consumer, key or tenant.
async fn usage(st: Shared, a: Actor, q: web::Query<UsageQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let q = q.into_inner();
    let mut params = Vec::new();
    match q.window.as_deref() {
        None => {}
        Some(w @ ("24h" | "7d" | "30d" | "total")) => params.push(format!("window={w}")),
        Some(_) => return Err(ApiError::bad("window: 24h, 7d, 30d or total")),
    }
    match q.group_by.as_deref() {
        None => {}
        Some(g @ ("model" | "provider" | "upstream_model" | "consumer" | "key" | "tenant")) => {
            params.push(format!("group_by={g}"));
        }
        Some(_) => {
            return Err(ApiError::bad(
                "group_by: model, provider, upstream_model, consumer, key or tenant",
            ));
        }
    }
    if let Some(t) = &q.tenant {
        params.push(encode_param("tenant", t)?);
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
        "/ai-gateway/usage".to_owned()
    } else {
        format!("/ai-gateway/usage?{}", params.join("&"))
    };
    relay(st.gateway.get(&path).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetQuery {
    consumer: Option<String>,
}

/// `GET /ai-gateway/budgets[?consumer=]` (Read): each budget's limits,
/// spend and reservations now.
async fn budgets(st: Shared, a: Actor, q: web::Query<BudgetQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let path = match &q.consumer {
        Some(c) => format!("/ai-gateway/budgets?{}", encode_param("consumer", c)?),
        None => "/ai-gateway/budgets".to_owned(),
    };
    relay(st.gateway.get(&path).await)
}

/// `GET /ai-gateway/providers/state` (Read): health, in-flight calls and
/// the last error of each provider (no key, no key path; `base_url` cut to
/// scheme and host for non-owners).
async fn provider_state(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let answer = st.gateway.get("/ai-gateway/providers").await;
    if a.is_owner() {
        return relay(answer);
    }
    let answer = answer.map(|mut r| {
        if r.status.is_success() {
            let mut v = r.json();
            if let Some(list) = v.get_mut("providers").and_then(Value::as_array_mut) {
                list.iter_mut().for_each(redact_provider);
            }
            r.body = serde_json::to_vec(&v).unwrap_or_default().into();
        }
        r
    });
    relay(answer)
}

/// `POST /ai-gateway/providers/{id}/test` (ConfigWrite, audited): asks the
/// provider for its model list. Free for every supported kind; the answer
/// says `"billable": false`.
async fn test(st: Shared, a: Actor, path: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let id = path.into_inner();
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ApiError::bad("provider id: letters, digits, '-', '_', '.'"));
    }
    let answer = st
        .gateway
        .call(
            http::Method::POST,
            &format!("/ai-gateway/providers/{id}/test"),
            None,
        )
        .await;
    let ok = answer.as_ref().ok().and_then(|r| {
        serde_json::from_slice::<Value>(&r.body)
            .ok()
            .and_then(|v| v.get("ok").and_then(Value::as_bool))
    });
    st.store
        .audit_best_effort(
            &a.name(),
            "ai_gateway.provider_tested",
            &format!("provider {id}"),
            json!({"ok": ok, "billable": false}),
            &a.ip,
        )
        .await;
    relay(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_carry_the_item_and_base() {
        let b: Put<AiBudget> = serde_json::from_value(json!({
            "id": "b", "scope": "consumer", "subject": "acme", "daily_spend": "1.50", "base": 4
        }))
        .expect("parses");
        assert_eq!(b.base, Some(4));
        assert_eq!(b.item.id, "b");
        assert!(
            serde_json::from_value::<Put<AiBudget>>(json!({
                "id": "b", "scope": "consumer", "subject": "acme", "nonsense": 1
            }))
            .is_err()
        );
    }

    #[test]
    fn non_owners_see_no_key_path_and_no_endpoint_path() {
        let mut p = json!({"id": "x", "base_url": "https://user:pw@api.example.com:8443/v1/secret?q=1",
                           "api_key_file": "/etc/keys/x.key"});
        redact_provider(&mut p);
        assert_eq!(
            p,
            json!({"id": "x", "base_url": "https://api.example.com:8443", "api_key_file_set": true})
        );
        let mut q = json!({"id": "y", "base_url": "http://127.0.0.1:11434"});
        redact_provider(&mut q);
        assert_eq!(q["base_url"], "http://127.0.0.1:11434");
        assert!(q.get("api_key_file_set").is_none());
    }

    #[test]
    fn upsert_and_remove() {
        let mut v = vec![1, 2];
        assert!(!upsert(&mut v, 2, |x| *x == 2));
        assert!(upsert(&mut v, 3, |x| *x == 3));
        assert!(remove(&mut v, |x| *x == 9, "n").is_err());
        assert!(remove(&mut v, |x| *x == 1, "n").is_ok());
        assert_eq!(v, [2, 3]);
    }
}
