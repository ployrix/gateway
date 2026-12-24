//! The web application firewall in the panel (ADR G0009).
//!
//! Reading (Read permission): the WAF's status, every route's policy and
//! the recent events (bounded; rule ids, variable names, method and path
//! without its query; never matched data). Changing (Settings permission:
//! owners and administrators): a route's policy, the top-level `waf`
//! section, and a re-sync of the WAF. Policy and endpoint changes are new
//! configuration versions made from the current one under the apply lock,
//! conditional on `base` (409 otherwise) and on the gateway's generation
//! (`X-Expected-Generation`), guarded and validated by the gateway's own
//! rules; every outcome is audited.

use super::api::{apply_error, guarded, waf_sync};
use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::rbac::Permission;
use crate::versions::{self, ApplyError};
use actix_web::{HttpResponse, web};
use ployrix_gateway_config::{GatewayConfig, ModuleId, RouteAction, WafEndpoint, WafPolicy};
use ployrix_gateway_waf::image;
use serde::Deserialize;
use serde_json::{Value, json};

/// Most events one request returns.
pub const MAX_EVENTS_PER_REQUEST: usize = 200;

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/waf")
            .route("", web::get().to(status))
            .route("/policies", web::get().to(policies))
            .route("/policies/{route}", web::put().to(set_policy))
            .route("/endpoint", web::put().to(set_endpoint))
            .route("/events", web::get().to(events))
            .route("/sync", web::post().to(sync)),
    );
}

/// The current version's id and document (adopting the running one).
async fn current(st: &Shared) -> ApiResult<(Option<i64>, Value)> {
    let id = versions::adopt_running(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?;
    let doc = match id {
        Some(id) => st
            .store
            .version_document(id)
            .await?
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or(Value::Null),
        None => Value::Null,
    };
    Ok((id, doc))
}

fn parsed(doc: &Value) -> Option<GatewayConfig> {
    serde_json::from_value(doc.clone()).ok()
}

/// `GET /waf`: the module, the endpoint, whether this process manages the
/// WAF and how its configuration stands, the hop's health as the gateway
/// sees it, and counts of protected routes.
async fn status(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let (id, doc) = current(&st).await?;
    let cfg = parsed(&doc);
    let (mut detect, mut block, mut off) = (0, 0, 0);
    for r in cfg.iter().flat_map(|c| &c.routes) {
        match r.waf.as_ref().map(|p| p.mode.as_str()) {
            Some("detect") => detect += 1,
            Some("block") => block += 1,
            Some(_) => off += 1,
            None => {}
        }
    }
    let health = match st.gateway.get("/modules").await {
        Ok(r) if r.status.is_success() => r.json()["modules"]
            .as_array()
            .and_then(|m| m.iter().find(|m| m["id"] == "waf"))
            .map(|m| m["health"].clone())
            .unwrap_or(Value::Null),
        _ => Value::Null,
    };
    let waf = st.gateway.waf();
    let mut sync = json!(waf.map(|w| w.status()).unwrap_or_default());
    if !a.is_owner() {
        super::hide_error_paths(&mut sync);
    }
    Ok(HttpResponse::Ok().json(json!({
        "version": id,
        "module_enabled": cfg.as_ref().is_some_and(|c| c.module_enabled(ModuleId::Waf)),
        "endpoint": cfg.as_ref().and_then(|c| c.waf.clone()),
        "managed": waf.is_some_and(|w| w.managed()),
        "engine": {"image": image::tag(), "crs_version": image::CRS_VERSION},
        "sync": sync,
        "health": health,
        "routes": {"detect": detect, "block": block, "off": off},
    })))
}

/// `GET /waf/policies`: every HTTP route, with its policy (or `null`) and
/// what it ends up as.
async fn policies(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let (id, doc) = current(&st).await?;
    let list: Vec<Value> = parsed(&doc)
        .map(|c| {
            c.routes
                .iter()
                .map(|r| {
                    let upstream = match &r.action {
                        RouteAction::Forward { upstream, .. } => Some(upstream.as_str()),
                        _ => None,
                    };
                    let effective = r.waf.as_ref().filter(|p| p.is_on()).map(|p| {
                        json!({
                            "fail_mode": crate::waf::effective_fail_mode(&c, p),
                            "active": c.waf.is_some() && c.module_enabled(ModuleId::Waf),
                        })
                    });
                    json!({
                        "route": r.id,
                        "tenant": r.tenant,
                        "hosts": r.hosts,
                        "path_prefix": r.path_prefix,
                        "upstream": upstream,
                        "policy": r.waf,
                        "effective": effective,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(HttpResponse::Ok().json(json!({"version": id, "routes": list})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsQuery {
    limit: Option<usize>,
    route: Option<String>,
}

/// `GET /waf/events?limit=&route=`: newest first, at most 200. Who asked,
/// and for which page, only for those who may watch requests (`null` for
/// everybody else).
async fn events(st: Shared, a: Actor, q: web::Query<EventsQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let limit = q.limit.unwrap_or(50).clamp(1, MAX_EVENTS_PER_REQUEST);
    if let Some(r) = &q.route
        && !ployrix_gateway_waf::render::valid_site_id(r)
    {
        return Err(ApiError::bad("route: not a route id"));
    }
    let visitors = a.need(Permission::Requests).is_ok();
    let list: Vec<Value> = st
        .gateway
        .waf()
        .map(|w| w.events(limit, q.route.as_deref()))
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let rules: Vec<Value> = e
                .rules
                .iter()
                .map(|h| {
                    json!({
                        "id": h.id,
                        "message": ployrix_gateway_waf::crs::message(h.id),
                        "target": h.target,
                    })
                })
                .collect();
            json!({
                "reference": e.tx_id,
                "time": e.time,
                "route": e.site,
                "client_ip": visitors.then_some(e.client_ip),
                "method": e.method,
                "path": visitors.then_some(e.path),
                "action": e.action,
                "score": e.score,
                "rules": rules,
            })
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({"events": list})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicy {
    /// `null` removes the route's policy.
    policy: Option<WafPolicy>,
    base: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEndpoint {
    /// `null` removes the section (no route may still use the WAF).
    endpoint: Option<WafEndpoint>,
    base: Option<i64>,
}

/// `PUT /waf/policies/{route}` (Settings).
async fn set_policy(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    body: web::Json<SetPolicy>,
) -> ApiResult<HttpResponse> {
    let route = path.into_inner();
    // Checked before it is used or written to the audit log: a path
    // parameter is percent-decoded and could carry line breaks.
    if !ployrix_gateway_config::is_valid_id(&route) {
        st.store
            .audit_best_effort(
                &a.name(),
                "waf.change_refused",
                "(invalid route id)",
                json!({"status": 400}),
                &a.ip,
            )
            .await;
        return Err(ApiError::bad("route: not a route id"));
    }
    let SetPolicy { policy, base } = body.into_inner();
    let target = route.clone();
    change(&st, &a, base, "waf.policy_changed", &target, move |doc| {
        let routes = doc["routes"]
            .as_array_mut()
            .ok_or_else(|| ApiError::new(404, "no such route"))?;
        let r = routes
            .iter_mut()
            .find(|r| r["id"] == route.as_str())
            .ok_or_else(|| ApiError::new(404, "no such route"))?;
        let old: Option<WafPolicy> = serde_json::from_value(r["waf"].clone()).ok().flatten();
        // A new exclusion must name a rule of the pinned CRS that may be
        // excluded; stored ones of a rule gone after an upgrade stay (the
        // renderer skips and reports them).
        if let Some(p) = &policy {
            for (i, e) in p.exclusions.iter().enumerate() {
                let known = old
                    .as_ref()
                    .is_some_and(|o| o.exclusions.iter().any(|x| x.rule_id == e.rule_id));
                if !known {
                    ployrix_gateway_waf::check_rule_id(e.rule_id)
                        .map_err(|m| ApiError::new(422, format!("exclusions[{i}]: {m}")))?;
                }
            }
        }
        let Some(obj) = r.as_object_mut() else {
            return Err(ApiError::new(422, "the route is not an object"));
        };
        let detail = json!({
            "before": old.as_ref().map(|p| p.mode.as_str()),
            "after": policy.as_ref().map(|p| p.mode.as_str()),
            "exclusions": policy.as_ref().map_or(0, |p| p.exclusions.len()),
        });
        match &policy {
            Some(p) => {
                obj.insert(
                    "waf".into(),
                    serde_json::to_value(p).map_err(|e| ApiError::bad(e.to_string()))?,
                );
            }
            None => {
                obj.remove("waf");
            }
        }
        Ok(detail)
    })
    .await
}

/// `PUT /waf/endpoint` (Settings).
async fn set_endpoint(
    st: Shared,
    a: Actor,
    body: web::Json<SetEndpoint>,
) -> ApiResult<HttpResponse> {
    let SetEndpoint { endpoint, base } = body.into_inner();
    change(&st, &a, base, "waf.endpoint_changed", "waf", move |doc| {
        let Some(obj) = doc.as_object_mut() else {
            return Err(ApiError::new(500, "the stored version is not an object"));
        };
        let detail = json!({
            "address": endpoint.as_ref().map(|e| e.address.to_string()),
            "fail_mode": endpoint.as_ref().map(|e| e.fail_mode),
        });
        match &endpoint {
            Some(e) => {
                obj.insert(
                    "waf".into(),
                    serde_json::to_value(e).map_err(|e| ApiError::bad(e.to_string()))?,
                );
            }
            None => {
                obj.remove("waf");
            }
        }
        Ok(detail)
    })
    .await
}

/// Edits the current version's document and applies it as a new version.
/// Every outcome is audited: `action` on success, `waf.change_refused` /
/// `_conflict` / `_failed` otherwise.
async fn change(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    action: &'static str,
    target: &str,
    edit: impl FnOnce(&mut Value) -> ApiResult<Value>,
) -> ApiResult<HttpResponse> {
    let result = change_inner(st, a, base, action, target, edit).await;
    let (action, detail, answer) = match result {
        Ok((version, mut detail)) => {
            if let Some(o) = detail.as_object_mut() {
                o.insert("version".into(), json!(version));
            }
            let sync = waf_sync(st, a);
            if let Some(o) = detail.as_object_mut() {
                o.insert("waf_sync".into(), sync.clone());
            }
            let ok = HttpResponse::Ok().json(json!({"version": version, "waf_sync": sync}));
            (Some(action), detail, Ok(ok))
        }
        Err(e) => {
            let action = match e.status.as_u16() {
                400 | 403 | 404 | 422 => Some("waf.change_refused"),
                409 => Some("waf.change_conflict"),
                s if s >= 500 => Some("waf.change_failed"),
                _ => None,
            };
            let detail = json!({"status": e.status.as_u16(), "error": e.message});
            (action, detail, Err(e))
        }
    };
    if let Some(action) = action {
        st.store
            .audit_best_effort(&a.name(), action, target, detail, &a.ip)
            .await;
    }
    answer
}

async fn change_inner(
    st: &Shared,
    a: &Actor,
    base: Option<i64>,
    action: &str,
    target: &str,
    edit: impl FnOnce(&mut Value) -> ApiResult<Value>,
) -> ApiResult<(i64, Value)> {
    a.need(Permission::Settings)?;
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
    let detail = edit(&mut doc)?;
    let new_text = serde_json::to_string_pretty(&doc).map_err(|e| ApiError::bad(e.to_string()))?;
    if let Err(e) = versions::read(&new_text).await {
        return Err(ApiError::new(422, e.to_string()));
    }
    guarded(st, a, &std::sync::Arc::new(doc)).await?;
    let version = versions::apply_locked(
        &st.store,
        &st.gateway,
        &new_text,
        Some(current),
        &a.name(),
        &format!("{action} {target}"),
    )
    .await
    .map_err(apply_error)?;
    Ok((version, detail))
}

/// `POST /waf/sync` (Settings): loads the running document's configuration
/// into the WAF again, whatever it runs now. Audited `waf.resynced`,
/// `waf.resync_failed` or `waf.resync_refused`.
async fn sync(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    if let Err(e) = a.need(Permission::Settings) {
        st.store
            .audit_best_effort(
                &a.name(),
                "waf.resync_refused",
                "waf",
                json!({"status": 403}),
                &a.ip,
            )
            .await;
        return Err(e);
    }
    let Some(w) = st.gateway.waf().filter(|w| w.managed()).cloned() else {
        return Err(ApiError::new(
            409,
            "this panel does not manage a WAF (start it with --waf-admin-socket)",
        ));
    };
    let result = {
        let _one_at_a_time = st.store.lock_apply().await;
        w.reconcile(&st.gateway, true).await
    };
    let (action, answer) = match &result {
        Ok(_) => (
            "waf.resynced",
            Ok(HttpResponse::Ok().json(json!({"sync": w.status()}))),
        ),
        Err(e) => ("waf.resync_failed", Err(ApiError::new(502, e.to_string()))),
    };
    st.store
        .audit_best_effort(
            &a.name(),
            action,
            "waf",
            json!({"error": result.err().map(|e| e.to_string())}),
            &a.ip,
        )
        .await;
    answer
}
