//! Capability modules in the panel: the list the gateway reports, and
//! switching one on or off as a new configuration version (validated,
//! guarded, applied with optimistic locking, audited). There is no other
//! way to change a module: the switch lives in the gateway's document.

use super::api::{apply_error, guarded};
use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::rbac::Permission;
use crate::versions::{self, ApplyError};
use actix_web::{HttpResponse, web};
use ployrix_gateway_config::{GatewayConfig, ModuleId, Modules};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/modules")
            .route("", web::get().to(list))
            .route("/{id}", web::put().to(switch)),
    );
}

/// `GET /modules`: every module as the gateway reports it (state, health,
/// users, footprint, navigation), plus the panel's own version. Readers;
/// never a made-up answer when the gateway is unreachable.
async fn list(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut report = gateway_modules(&st).await?;
    if let Some(o) = report.as_object_mut() {
        o.insert("panel_version".into(), json!(env!("CARGO_PKG_VERSION")));
    }
    Ok(HttpResponse::Ok().json(report))
}

async fn gateway_modules(st: &Shared) -> ApiResult<Value> {
    match st.gateway.get("/modules").await {
        Ok(r) if r.status.is_success() => Ok(r.json()),
        Ok(r) => Err(ApiError::new(
            502,
            format!("the gateway answered {}", r.status),
        )),
        Err(e) => Err(ApiError::unreachable(&e)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Switch {
    enabled: bool,
    /// The version the caller looked at; another current version is a
    /// conflict (409). Without it, the current version is the base.
    base: Option<i64>,
    /// Check only: what would be refused and what uses the module.
    #[serde(default)]
    dry_run: bool,
}

/// What a switch answered, and the audit row it earns (`None`: nothing
/// changed and nothing was attempted, e.g. a dry run).
struct Outcome {
    response: HttpResponse,
    audit: Option<(&'static str, Value)>,
}

/// `PUT /modules/{id}`: switches a module through a new configuration
/// version. Settings-level accounts only (owners and administrators, CSRF-
/// checked like every mutation: a module is a capability of the whole
/// gateway, and `observability` and `cluster` carry its audit trail and
/// its HA); refused with every user named when the configuration still
/// uses the module. Every outcome (applied, refused, conflicting, failed)
/// is audited; an audit that cannot be written never changes the answer.
async fn switch(
    st: Shared,
    a: Actor,
    id: web::Path<String>,
    body: web::Json<Switch>,
) -> ApiResult<HttpResponse> {
    let target = id.into_inner();
    let result = switch_inner(&st, &a, &target, body.into_inner()).await;
    let name =
        ModuleId::parse(&target).map_or_else(|| "unknown".to_owned(), |m| m.name().to_owned());
    let (audit, answer) = match result {
        Ok(Outcome { response, audit }) => (audit, Ok(response)),
        Err(e) => {
            let action = match e.status.as_u16() {
                403 | 422 => Some("module.change_refused"),
                409 => Some("module.change_conflict"),
                s if s >= 500 => Some("module.change_failed"),
                _ => None,
            };
            let detail = json!({"status": e.status.as_u16(), "error": e.message});
            (action.map(|x| (x, detail)), Err(e))
        }
    };
    if let Some((action, detail)) = audit {
        st.store
            .audit_best_effort(&a.name(), action, &name, detail, &a.ip)
            .await;
    }
    answer
}

async fn switch_inner(st: &Shared, a: &Actor, target: &str, body: Switch) -> ApiResult<Outcome> {
    a.need(Permission::Settings)?;
    let module = ModuleId::parse(target).ok_or_else(|| ApiError::new(404, "no such module"))?;
    let Switch {
        enabled,
        base,
        dry_run,
    } = body;
    let reply = |response: HttpResponse| Outcome {
        response,
        audit: None,
    };
    // A module this build does not have cannot be switched on, also when
    // the document's default already counts it as on.
    if enabled && !module.built() {
        return Err(ApiError::new(
            422,
            ployrix_gateway_config::modules::AI_GATEWAY_NOT_BUILT,
        ));
    }

    // From reading the current version to marking the new one applied, no
    // other change may start: the second writer sees this one's result.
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
    let mut modules: Modules = match obj.get("modules") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            ApiError::new(
                422,
                format!("the current configuration's modules section is unreadable: {e}"),
            )
        })?,
        None => Modules::default(),
    };
    let before = modules.clone();
    modules.set(module, enabled);
    if modules.is_empty() {
        obj.remove("modules");
    } else {
        obj.insert(
            "modules".into(),
            serde_json::to_value(&modules).map_err(|e| ApiError::bad(e.to_string()))?,
        );
    }

    // The checks the gateway will make, so the answer can name every user.
    let mut errors = check(&doc);
    // Flags of the gateway process that run the module (only the gateway
    // knows them; it would refuse the version too).
    let process_users: Vec<Value> = if enabled {
        Vec::new()
    } else {
        gateway_modules(st)
            .await
            .ok()
            .and_then(|r| {
                r["modules"].as_array().and_then(|l| {
                    l.iter()
                        .find(|m| m["id"] == module.name())
                        .and_then(|m| m["process_users"].as_array().cloned())
                })
            })
            .unwrap_or_default()
    };
    if !process_users.is_empty() {
        errors.push(json!({
            "path": format!("modules.{module}"),
            "message": format!(
                "{module} is disabled but this gateway runs it because of {}; restart the gateway without them first",
                process_users.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
            ),
        }));
    }
    let users = GatewayConfig::from_json(text.as_bytes())
        .map(|c| c.module_users(module))
        .unwrap_or_default();

    // What the real switch would be refused for beyond validity, so a dry
    // run never says "valid" for a change that then answers 403.
    let doc = std::sync::Arc::new(doc);
    let guard = match errors.is_empty() {
        true => guarded(st, a, &doc).await,
        false => Ok(()),
    };
    if dry_run {
        let reason = guard.as_ref().err().map(|e| e.message.clone());
        if let Some(r) = &reason {
            errors.push(json!({"path": "", "message": r}));
        }
        return Ok(reply(HttpResponse::Ok().json(json!({
            "module": module,
            "enabled": enabled,
            "changes": modules != before,
            "valid": errors.is_empty(),
            "reason": reason,
            "errors": errors,
            "used_by": users,
            "process_users": process_users,
        }))));
    }
    if !errors.is_empty() {
        let first = errors[0]["message"]
            .as_str()
            .unwrap_or("refused")
            .to_owned();
        return Ok(Outcome {
            response: HttpResponse::UnprocessableEntity().json(json!({
                "error": first,
                "errors": errors,
                "used_by": users,
            })),
            audit: Some((
                "module.change_refused",
                json!({"enabled": enabled, "status": 422, "error": first, "used_by": users}),
            )),
        });
    }
    if modules == before {
        return Ok(reply(HttpResponse::Ok().json(json!({
            "version": current, "module": module, "enabled": enabled, "changed": false
        }))));
    }
    guard?;
    let text = serde_json::to_string_pretty(&*doc).map_err(|e| ApiError::bad(e.to_string()))?;
    let note = format!(
        "module {module} {}",
        if enabled { "enabled" } else { "disabled" }
    );
    let outcome = versions::apply_locked(
        &st.store,
        &st.gateway,
        &text,
        Some(current),
        &a.name(),
        &note,
    )
    .await;
    match outcome {
        Ok(version) => Ok(Outcome {
            response: HttpResponse::Ok().json(json!({
                "version": version, "module": module, "enabled": enabled, "changed": true
            })),
            audit: Some((
                if enabled {
                    "module.enabled"
                } else {
                    "module.disabled"
                },
                json!({"enabled": enabled, "version": version}),
            )),
        }),
        // A conflict is audited as one by the wrapper (409); anything else
        // that failed is "change_failed" with the reason.
        Err(e) => Err(apply_error(e)),
    }
}

/// Every validation error of a document, with field paths.
fn check(doc: &Value) -> Vec<Value> {
    let mut cfg: GatewayConfig = match serde_json::from_value(doc.clone()) {
        Ok(c) => c,
        Err(e) => return vec![json!({"path": "", "message": e.to_string()})],
    };
    cfg.normalize();
    match cfg.validate() {
        Ok(()) => Vec::new(),
        Err(v) => {
            v.0.into_iter()
                .map(|e| json!({"path": e.path, "message": e.message}))
                .collect()
        }
    }
}
