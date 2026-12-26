//! The management API: gateway status, configuration versions, accounts,
//! API tokens, email settings and the audit log; and the embedded panel.

use super::auth::Actor;
use super::{ApiError, ApiResult, Shared, mail};
use crate::alerts;
use crate::guard;
use crate::rbac::{Permission, Role};
use crate::versions::{self, ApplyError};
use actix_web::{HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use std::net::SocketAddr;
use std::sync::Arc;

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1")
            .route("/gateway/status", web::get().to(gw_status))
            .route("/blocklist/status", web::get().to(gw_blocklist))
            .route("/gateway/providers", web::get().to(gw_providers))
            .route("/containers", web::get().to(containers))
            .route("/inspect", web::post().to(inspect))
            .route("/rollouts/plan", web::post().to(rollout_plan))
            .route("/nodes", web::get().to(nodes_list))
            .route("/nodes/sync", web::post().to(nodes_sync))
            .route("/nodes/invites", web::post().to(nodes_invite))
            // Enrollment and renewal are proved with the invite or the
            // node's renewal secret, not a session (ADR-G0013).
            .route("/nodes/enroll", web::post().to(nodes_enroll))
            .route("/nodes/renew", web::post().to(nodes_renew))
            .route("/nodes/{name}", web::delete().to(nodes_remove))
            // Larger than the default limit: read by `json_body` once the
            // caller is authorized.
            .route("/migrate/plan", web::post().to(migrate_plan))
            .route("/browse/roots", web::get().to(browse_roots))
            .route("/browse", web::get().to(browse))
            .route("/containers/labels", web::post().to(container_labels))
            .route("/gateway/metrics", web::get().to(gw_metrics))
            .route("/traffic/routes", web::get().to(traffic_routes))
            .route("/traffic/stream", web::get().to(traffic_stream))
            .route("/requests", web::post().to(requests))
            .route("/cache/purge", web::post().to(cache_purge))
            .route("/cache/stats", web::get().to(cache_stats))
            .route("/cache/paths", web::get().to(cache_paths))
            .route("/config", web::get().to(config_current))
            // Whole documents (`PUT /config`, `/config/validate`) are read
            // by `document_body`: larger than the default limit (the
            // gateway itself takes up to 64 MiB; the CLI sends up to 16).
            .route("/config", web::put().to(config_apply))
            .route("/config/validate", web::post().to(config_validate))
            .route("/config/pipeline", web::post().to(config_pipeline))
            .route("/domains/plan", web::post().to(domain_plan))
            .route("/presets/plan", web::post().to(preset_plan))
            .route("/middleware-sets", web::get().to(middleware_sets))
            .route("/middleware-sets/{name}", web::put().to(middleware_set_put))
            .route(
                "/middleware-sets/{name}",
                web::delete().to(middleware_set_delete),
            )
            .route(
                "/middleware-sets/{name}/plan",
                web::post().to(middleware_set_plan),
            )
            .route("/certificates", web::get().to(certificates))
            // Larger than the default limit: read by `json_body` once the
            // caller is authorized.
            .route("/certificates/import", web::post().to(certificate_import))
            .route("/certificates/prune", web::post().to(certificate_prune))
            .route(
                "/certificates/{name}/renew",
                web::post().to(certificate_renew),
            )
            .route("/config/schema", web::get().to(config_schema))
            .route("/config/basic-auth-hash", web::post().to(basic_auth_hash))
            // Larger than the default limit: read by `json_body` once the
            // caller is authorized.
            .route("/error-pages/preview", web::post().to(preview_create))
            .route("/error-pages/preview/{id}", web::get().to(preview_get))
            .route(
                "/config/remove-unavailable",
                web::post().to(config_remove_unavailable),
            )
            .route("/config/versions", web::get().to(config_versions))
            .route("/config/versions/{id}", web::get().to(config_version))
            .route(
                "/config/versions/{id}/rollback",
                web::post().to(config_rollback),
            )
            .route("/users", web::get().to(users))
            .route("/users", web::post().to(user_create))
            .route("/users/{id}", web::patch().to(user_update))
            .route("/users/{id}", web::delete().to(user_delete))
            .route("/users/{id}/sessions/revoke", web::post().to(user_revoke))
            .route("/tokens", web::get().to(tokens))
            .route("/tokens", web::post().to(token_create))
            .route("/tokens/{id}", web::delete().to(token_revoke))
            .route("/settings/email", web::get().to(email_get))
            .route("/settings/email", web::put().to(email_put))
            .route("/settings/email/test", web::post().to(email_test))
            .route("/alerts", web::get().to(alerts_get))
            .route("/settings/alerts", web::get().to(alerts_settings_get))
            .route("/settings/alerts", web::put().to(alerts_settings_put))
            .route("/settings/alerts/test", web::post().to(alerts_test))
            .route("/settings/geoip", web::get().to(geoip_get))
            .route("/settings/geoip", web::put().to(geoip_put))
            .route("/geoip/status", web::get().to(geoip_status))
            .route("/geoip/update-now", web::post().to(geoip_update_now))
            .route("/audit", web::get().to(audit))
            .route("/security/posture", web::get().to(posture))
            .route("/backups", web::get().to(backups))
            .route("/backups", web::post().to(backup_create))
            .route("/backups/policy", web::put().to(backup_policy))
            .route("/backups/{name}", web::get().to(backup_download))
            .route("/backups/{name}", web::delete().to(backup_delete))
            .route("/backups/{name}/verify", web::post().to(backup_verify))
            .route("/health", web::get().to(health)),
    );
}

async fn health() -> HttpResponse {
    HttpResponse::Ok().json(json!({"ok": true}))
}

/// Passes a gateway answer through (JSON or text), or says the gateway is
/// unreachable — never a made-up value.
pub(super) fn relay(r: Result<crate::gateway::Answer, String>) -> ApiResult<HttpResponse> {
    match r {
        Ok(a) if a.status.is_success() => Ok(HttpResponse::Ok()
            .content_type(
                if a.body.first() == Some(&b'{') || a.body.first() == Some(&b'[') {
                    "application/json"
                } else {
                    "text/plain; charset=utf-8"
                },
            )
            .body(a.body)),
        Ok(a) => Err(ApiError::new(
            502,
            format!("the gateway answered {}", a.status),
        )),
        Err(e) => Err(ApiError::unreachable(&e)),
    }
}

async fn gw_status(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut answer = st.gateway.get("/status").await;
    super::for_reader(&a, &mut answer);
    relay(answer)
}

/// The lists of known bad addresses: how many entries, how fresh.
async fn gw_blocklist(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    relay(st.gateway.get("/blocklist").await)
}

async fn gw_providers(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut answer = st.gateway.get("/providers").await;
    super::for_reader(&a, &mut answer);
    relay(answer)
}

/// `GET /containers`: the containers the gateway's Docker provider sees
/// (names, Compose project and service, networks, addresses, ports, opt-in;
/// no other labels, no environment). The admin never reaches Docker: this
/// reads the gateway's provider report. `enabled: false` without `--docker`.
async fn containers(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut answer = st.gateway.get("/providers").await;
    super::for_reader(&a, &mut answer);
    let r = answer.map_err(|e| ApiError::unreachable(&e))?;
    if !r.status.is_success() {
        return Err(ApiError::new(
            502,
            format!("the gateway answered {}", r.status),
        ));
    }
    Ok(HttpResponse::Ok().json(container_view(&r.json()["docker"])))
}

/// `GET /security/posture`: the panel's own security posture (accounts,
/// second factors, tokens, failed sign-ins, how it is reached). It names
/// accounts, so it needs both `users` and `audit`.
async fn posture(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    a.need(Permission::Audit)?;
    let now = crate::store::now();
    let running = match st.store.current_version().await? {
        Some(id) => st.store.version_document(id).await?,
        None => None,
    };
    let running = running.and_then(|d| serde_json::from_str(&d).ok());
    let facts = crate::posture::Facts {
        now,
        shares_its_host: running.and_then(|d| guard::shares_its_host(&d, &st.panel.public_url)),
        public_url: st.panel.public_url.clone(),
        allow_networks: st.panel.allow.len(),
        proxy_socket: st.panel.proxy_socket.is_some(),
        tcp: st.panel.tcp,
        web: st.panel.web,
        root_socket: st.panel.root_socket.is_some(),
        browse_roots: st.panel.browse_roots.len(),
        control: st.gateway.addr().clone(),
        show_paths: a.is_owner(),
        users: st.store.users().await?,
        tokens: crate::posture::tokens(&st.store.api_tokens_of(None).await?),
        failed_logins: st.store.failed_logins_since(now - 86_400).await?,
    };
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "checked_at": now,
        "checks": crate::posture::assess(&facts),
    })))
}

/// `POST /inspect`: which route each listener gives a request. The
/// gateway answers from its live routers (`POST /explain`); the panel adds
/// the chosen route's view and the routes sharing the host.
async fn inspect(
    st: Shared,
    a: Actor,
    body: web::Json<serde_json::Value>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let q = serde_json::to_vec(&body.into_inner()).map_err(|e| ApiError::bad(e.to_string()))?;
    let r = st
        .gateway
        .call(http::Method::POST, "/explain", Some(q))
        .await
        .map_err(|e| ApiError::unreachable(&e))?;
    let answer = r.json();
    if r.status == http::StatusCode::BAD_REQUEST {
        return Err(ApiError::bad(
            answer["error"]
                .as_str()
                .unwrap_or("not a valid request")
                .to_owned(),
        ));
    }
    if r.status == http::StatusCode::NOT_FOUND {
        return Err(ApiError::new(
            502,
            "this gateway has no Route Inspector (upgrade it)".to_owned(),
        ));
    }
    if !r.status.is_success() {
        return Err(ApiError::new(
            502,
            format!("the gateway answered {}", r.status),
        ));
    }
    let doc = st
        .gateway
        .get("/config")
        .await
        .ok()
        .filter(|c| c.status.is_success())
        .map(|c| c.json())
        .unwrap_or_default();
    Ok(HttpResponse::Ok().json(crate::inspect::enrich(&answer, &doc)))
}

/// `POST /containers/labels`: the `ployrix.gateway.*` labels for a
/// container, as Compose and `docker run` text (`admin::labels`). Text only:
/// no container is touched.
async fn container_labels(
    a: Actor,
    body: web::Json<crate::labels::Request>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let built = crate::labels::build(&body).map_err(ApiError::bad)?;
    Ok(HttpResponse::Ok().json(built))
}

/// `GET /browse/roots`: the folders the pickers may list (`--browse-root`).
async fn browse_roots(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let roots: Vec<Value> = st
        .panel
        .browse_roots
        .iter()
        .enumerate()
        .map(|(i, p)| json!({"root": i, "path": p.display().to_string()}))
        .collect();
    Ok(HttpResponse::Ok().json(json!({"roots": roots})))
}

#[derive(serde::Deserialize)]
struct BrowseQuery {
    root: usize,
    #[serde(default)]
    path: String,
}

/// `GET /browse?root=<n>&path=<rel>`: names in one folder below an
/// allow-listed root (`admin::browse`: no link followed, no file read,
/// secrets never listed).
async fn browse(st: Shared, a: Actor, q: web::Query<BrowseQuery>) -> ApiResult<HttpResponse> {
    use crate::browse::BrowseError as E;
    a.need(Permission::ConfigWrite)?;
    if st.panel.browse_roots.is_empty() {
        return Err(ApiError::new(
            404,
            "no folder is allow-listed for browsing (start the panel with --browse-root)",
        ));
    }
    let roots = st.panel.browse_roots.clone();
    let q = q.into_inner();
    let r = web::block(move || crate::browse::list(&roots, q.root, &q.path))
        .await
        .map_err(|e| ApiError::new(500, format!("browsing: {e}")))?;
    match r {
        Ok(l) => Ok(HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(l)),
        Err(e @ (E::Bad(_) | E::NotAFolder)) => Err(ApiError::bad(e.to_string())),
        Err(e @ E::NotFound) => Err(ApiError::new(404, e.to_string())),
        Err(e @ E::Denied) => Err(ApiError::new(403, e.to_string())),
        Err(e @ E::Io(_)) => Err(ApiError::new(500, e.to_string())),
    }
}

/// The panel's view of the provider report: state and the discovered list.
fn container_view(d: &Value) -> Value {
    if !d.is_object() {
        return json!({"enabled": false, "containers": []});
    }
    json!({
        "enabled": true,
        "mode": d["mode"],
        "connected": d["connected"],
        "last_sync_unix": d["last_sync_unix"],
        "last_error": d["last_error"],
        "containers": d["discovered"].as_array().cloned().unwrap_or_default(),
    })
}

async fn gw_metrics(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    relay(st.gateway.get("/metrics").await)
}

/// `GET /traffic/routes`: per-route counters since the gateway started
/// (answers by class, durations, p50/p95), from its own metrics; clients
/// poll and take differences for rates.
async fn traffic_routes(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let answer = st
        .gateway
        .get("/metrics")
        .await
        .map_err(|e| ApiError::unreachable(&e))?;
    if !answer.status.is_success() {
        return Err(ApiError::new(
            502,
            format!("the gateway answered {}", answer.status),
        ));
    }
    let text = String::from_utf8_lossy(&answer.body);
    let routes = crate::traffic::parse(&text);
    let at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    Ok(HttpResponse::Ok().json(json!({"at_ms": at_ms, "routes": routes})))
}

/// The credential a live stream checks again while it is open. An API
/// token is kept (zeroized on drop) because only its plain value can be
/// looked up; it is never logged or sent. On root's socket the connection
/// itself is the credential (the kernel reported the peer as root when it
/// connected, [`super::RootPeer`]); what can change while it is open is the
/// terminal account, kept here by id.
#[derive(Clone)]
enum StreamCredential {
    Session(String),
    Token(zeroize::Zeroizing<String>),
    RootPeer(i64),
}

impl std::fmt::Debug for StreamCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Session(_) => "Session(***)",
            Self::Token(_) => "Token(***)",
            Self::RootPeer(_) => "RootPeer",
        })
    }
}

/// Whether the stream's session (full, live, not disabled), token or, on
/// root's socket, the terminal account (still there, not disabled) still
/// grants `Read`. Any store error ends the stream (the panel reconnects).
async fn still_reads(st: &Shared, c: &StreamCredential) -> bool {
    match c {
        StreamCredential::Session(id_hash) => {
            let Ok(Some(uid)) = st.store.session_live(id_hash).await else {
                return false;
            };
            matches!(st.store.user(uid).await, Ok(Some(u))
                if u.mfa_enabled && !u.disabled && u.role.permissions().contains(&Permission::Read))
        }
        StreamCredential::Token(t) => matches!(st.store.api_token(t).await,
            Ok(Some((_, p))) if p.contains(&Permission::Read)),
        StreamCredential::RootPeer(uid) => matches!(st.store.user(*uid).await, Ok(Some(u))
            if !u.disabled
                && crate::accounts::is_terminal_account(&u.email)
                && u.role.permissions().contains(&Permission::Read)),
    }
}

/// `GET /traffic/stream`: live per-route rates as Server-Sent Events
/// (`event: traffic` every 2 s, `event: error` when the gateway cannot be
/// read, `event: end` before closing a stream whose session or token no
/// longer grants `Read`). One shared reading of the gateway's counters
/// serves every stream; streams are limited in total and per account.
async fn traffic_stream(
    st: Shared,
    hub: web::Data<crate::traffic::live::Hub>,
    a: Actor,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    // The listener's fact about the connection, never a header: the
    // extractor took the same one to act as the terminal account.
    let root_peer = req
        .conn_data::<super::RootPeer>()
        .is_some_and(|p| p.trusted);
    let cred = match &a.session {
        _ if root_peer => StreamCredential::RootPeer(a.user.id),
        Some(s) => StreamCredential::Session(s.id_hash.clone()),
        // The extractor accepted this bearer token a moment ago.
        None => StreamCredential::Token(zeroize::Zeroizing::new(
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|t| t.trim().to_owned())
                .ok_or_else(ApiError::unauthorized)?,
        )),
    };
    let sub = hub
        .subscribe(a.user.id)
        .map_err(|e| ApiError::new(429, e.to_string()))?;
    let st = st.into_inner();
    let body = crate::traffic::live::body(sub, move || {
        let st = web::Data::from(st.clone());
        let cred = cred.clone();
        async move { still_reads(&st, &cred).await }
    });
    Ok(HttpResponse::Ok()
        .content_type("text/event-stream")
        // Proxies (nginx) must pass events through as they come.
        .insert_header(("x-accel-buffering", "no"))
        .streaming(body))
}

/// `POST /requests`: the requests one gateway answered since the last
/// question ([`crate::watching`]).
async fn requests(
    st: Shared,
    a: Actor,
    body: web::Json<crate::watching::Question>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Requests)?;
    let q = body.into_inner();
    let node = q.node.as_deref().unwrap_or_default();
    let far = match node {
        "" => None,
        name => {
            let n = st
                .store
                .node(name)
                .await?
                .ok_or_else(|| ApiError::new(404, "no such node"))?;
            Some(
                crate::nodes::api(&st.store, &n)
                    .await
                    .map_err(|e| ApiError::unreachable(&e))?
                    .at_most(crate::watching::MAX_ANSWER),
            )
        }
    };
    if q.too_long() {
        return Err(ApiError::bad("the filter is too long"));
    }
    let ask = serde_json::to_vec(&q.for_gateway()).map_err(|e| ApiError::bad(e.to_string()))?;
    let r = far
        .as_ref()
        .unwrap_or(&st.gateway)
        .call(http::Method::POST, "/requests", Some(ask))
        .await
        .map_err(|e| ApiError::unreachable(&e))?;
    let refused = |status: u16| {
        let said = r.error();
        Err(ApiError::new(
            status,
            said.unwrap_or_else(|| "not a valid question".to_owned()),
        ))
    };
    match r.status.as_u16() {
        400 => refused(400),
        429 => refused(429),
        404 => Err(ApiError::new(
            502,
            "this gateway cannot show its requests (upgrade it)",
        )),
        s if !(200..300).contains(&s) => {
            Err(ApiError::new(502, format!("the gateway answered {s}")))
        }
        _ => {
            let now = std::time::Instant::now();
            if st.watching.due(&a.name(), node, &q, now) {
                // A filter the gateway refuses shows nothing and leaves no
                // entry; those it takes are not to fill the log either.
                if !st
                    .store
                    .limits
                    .watched
                    .allow(&a.name(), crate::store::now())
                {
                    return Err(ApiError::new(
                        429,
                        "too many different filters in a minute; wait and try again",
                    ));
                }
                // Before the answer: nobody sees requests without the audit
                // log saying so.
                st.store
                    .audit(
                        &a.name(),
                        "requests.watched",
                        if node.is_empty() { "gateway" } else { node },
                        json!({"filter": q.filter}),
                        &a.ip,
                    )
                    .await?;
                st.watching.written(&a.name(), node, &q, now);
            }
            let answer = crate::watching::explained(&r.body)
                .ok_or_else(|| ApiError::new(502, "the gateway's answer cannot be read"))?;
            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .body(answer))
        }
    }
}

/// `POST /cache/purge`: drops pages from the gateway's cache. Config
/// writers only (it changes what visitors are served); audited without the
/// URLs or tags.
async fn cache_purge(
    st: Shared,
    a: Actor,
    body: web::Json<crate::cache::PurgeRequest>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let req = body.into_inner();
    let payload = crate::cache::purge_body(&req).map_err(ApiError::bad)?;
    if !st
        .store
        .limits
        .cache_purges
        .allow(&format!("user:{}", a.user.id), crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "too many purges in a minute; wait and try again",
        ));
    }
    let bytes = serde_json::to_vec(&payload).map_err(|e| ApiError::bad(e.to_string()))?;
    let target = format!("{}/{}", req.tenant, req.host.as_deref().unwrap_or("*"));
    // Written first: a purge the audit log could not record does not run.
    st.store
        .audit(
            &a.name(),
            "cache.purge_requested",
            &target,
            json!({"kind": req.kind(), "count": req.count()}),
            &a.ip,
        )
        .await?;
    let answer = st
        .gateway
        .call(http::Method::POST, "/cache/purge", Some(bytes))
        .await;
    let ok = matches!(&answer, Ok(r) if r.status.is_success());
    st.store
        .audit(
            &a.name(),
            if ok {
                "cache.purged"
            } else {
                "cache.purge_failed"
            },
            &target,
            json!({"kind": req.kind(), "count": req.count()}),
            &a.ip,
        )
        .await?;
    match answer {
        Ok(r) if r.status.is_success() => Ok(HttpResponse::Ok().json(json!({
            "purged": r.json()["purged"].as_u64().unwrap_or(0)
        }))),
        // The gateway's own message for a request it refused.
        Ok(r) if r.status == http::StatusCode::UNPROCESSABLE_ENTITY => Err(ApiError::new(
            422,
            r.json()["error"]
                .as_str()
                .unwrap_or("the gateway refused the purge")
                .chars()
                .take(300)
                .collect::<String>(),
        )),
        Ok(r) => Err(ApiError::new(
            502,
            format!("the gateway answered {}", r.status),
        )),
        Err(e) => Err(ApiError::unreachable(&e)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatsQuery {
    tenant: Option<String>,
    host: Option<String>,
}

/// `GET /cache/stats`: what the gateway's cache answered per tenant and
/// host (HIT, STALE, REVALIDATED, MISS, BYPASS), optionally for one.
async fn cache_stats(st: Shared, a: Actor, q: web::Query<StatsQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let path =
        crate::cache::stats_path(q.tenant.as_deref(), q.host.as_deref()).map_err(ApiError::bad)?;
    relay(st.gateway.get(&path).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathsQuery {
    tenant: String,
    host: String,
    prefix: Option<String>,
    limit: Option<u32>,
}

/// `GET /cache/paths`: the paths cached for a tenant's host (no query
/// strings, no private pages), for the forms' suggestions.
async fn cache_paths(st: Shared, a: Actor, q: web::Query<PathsQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let path = crate::cache::paths_path(&q.tenant, &q.host, q.prefix.as_deref(), q.limit)
        .map_err(ApiError::bad)?;
    relay(st.gateway.get(&path).await)
}

/// The running configuration and the version it is (adopting it first if
/// it was changed outside the panel).
async fn config_current(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let id = versions::adopt_running(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?;
    let doc = match id {
        Some(id) => st.store.version_document(id).await?,
        None => None,
    };
    let mut doc: serde_json::Value = doc.as_deref().map_or(serde_json::Value::Null, |d| {
        serde_json::from_str(d).unwrap_or(serde_json::Value::Null)
    });
    view(&a, &mut doc);
    Ok(HttpResponse::Ok().json(json!({"version": id, "document": doc})))
}

/// A configuration document as this caller may read it: without
/// `config_write`, basic-auth hashes and request header values are
/// replaced; for everyone but owners, the paths of secret files are
/// (`guard::hide_secret_paths`; written back unchanged they keep the
/// stored path, see [`keep_hidden`]).
pub(super) fn view(a: &Actor, doc: &mut serde_json::Value) {
    if !a.permissions.contains(&Permission::ConfigWrite) {
        guard::redact(doc);
    }
    if !a.is_owner() {
        guard::hide_secret_paths(doc);
    }
}

/// The document of the version the panel last applied or adopted.
async fn current_document(st: &Shared) -> ApiResult<Option<Document>> {
    match st.store.current_version().await? {
        Some(id) => stored_document(st, id).await,
        None => Ok(None),
    }
}

async fn stored_document(st: &Shared, id: i64) -> ApiResult<Option<Document>> {
    let text = st.store.version_document(id).await?;
    Ok(text
        .and_then(|d| serde_json::from_str(&d).ok())
        .map(Arc::new))
}

/// A configuration document, shared with the thread that judges it.
pub(super) type Document = Arc<serde_json::Value>;

/// In a document as sent, puts the stored path back wherever a secret
/// file's path is the marker non-owners are shown (`old`: the document it
/// was read from and replaces). `true` when the document was changed by
/// this. Whoever sends it: an owner who applies a document that someone
/// else (or a token without the settings scope) read keeps the paths too,
/// and the marker is never stored as a path.
fn keep_hidden(
    sent: &[u8],
    old: Option<&serde_json::Value>,
    new: &mut serde_json::Value,
) -> ApiResult<bool> {
    if !guard::may_hold_hidden(sent) {
        return Ok(false);
    }
    guard::restore_secret_paths(old, new).map_err(|guard::Refused(m)| ApiError::forbidden(m))?;
    Ok(true)
}

/// Refuses a change this actor may not make (see `guard`), comparing with
/// the version the panel last applied or adopted. The comparison is only
/// as good as the moment it is made: callers hold [`Store::lock_apply`]
/// from before this call until the change is applied, so no other writer
/// can replace the document in between.
///
/// [`Store::lock_apply`]: crate::store::Store::lock_apply
pub(super) async fn guarded(st: &Shared, a: &Actor, new: &Document) -> ApiResult<()> {
    let old = current_document(st).await?;
    guard_change(st, a, old.as_ref(), new).await
}

/// [`guarded`] from a document that is at hand.
pub(super) async fn guard_change(
    st: &Shared,
    a: &Actor,
    old: Option<&Document>,
    new: &Document,
) -> ApiResult<()> {
    judge(st, a, old, new)
        .await
        .map_err(|against| match against {
            Against::Invalid(m) => apply_error(ApplyError::Invalid(m)),
            Against::Refused(e) => e,
        })
}

/// What [`judge`] has against a change.
enum Against {
    /// The document is not valid, which every apply refuses.
    Invalid(String),
    Refused(ApiError),
}

impl<E: Into<ApiError>> From<E> for Against {
    fn from(e: E) -> Self {
        Self::Refused(e.into())
    }
}

/// Whoever may not make a change is told that first, also when the document
/// is not valid, as long as judging it costs no more than judging a valid
/// one ([`guard::is_measured`]).
async fn judge(
    st: &Shared,
    a: &Actor,
    old: Option<&Document>,
    new: &Document,
) -> Result<(), Against> {
    let who = guard::Who {
        // An owner's session, or an owner's API token that carries the
        // Settings scope ([`Actor::is_owner`]): a token is only what its
        // scopes say, so an owner's `read, config_write` token changes
        // what an Operator may change and nothing more.
        owner: a.is_owner(),
        certificates: a.permissions.contains(&Permission::Certificates),
        settings: a.permissions.contains(&Permission::Settings),
    };
    let nodes = st.store.nodes().await?;
    let prot = guard::Protected::new(st.store.dir(), st.gateway.token_file())
        .with_token_files(nodes.iter().map(|n| std::path::Path::new(&n.token_file)))
        .with_panel_socket(st.panel.proxy_socket.as_deref())
        .with_root_socket(st.panel.root_socket.as_ref().map(|r| r.path.as_path()))
        .with_sites_dir(st.panel.sites.as_deref().map(crate::sites::Sites::dir))
        .with_geoip_dir(st.geoip.dir())
        .with_own_ports(&st.panel.own_ports)
        .with_public_url(&st.panel.public_url);
    let (sites, before, after) = (st.panel.sites.clone(), old.cloned(), new.clone());
    let judged = move || {
        let (old, new) = (before.as_deref(), &*after);
        let text = serde_json::to_vec(new).map_err(|e| ApiError::bad(e.to_string()))?;
        let valid = ployrix_gateway_config::GatewayConfig::from_json(&text);
        let read = match &valid {
            Ok(read) => serde_json::to_value(read).map_err(|e| ApiError::bad(e.to_string()))?,
            Err(e) => match guard::as_read(new).filter(guard::is_measured) {
                Some(read) => read,
                None => return Err(Against::Invalid(e.to_string())),
            },
        };
        guard::same_shape(new, &read).map_err(|m| ApiError::new(422, m))?;
        if let Some(m) = sites.and_then(|s| s.missing_release(new)) {
            return Err(ApiError::new(409, m).into());
        }
        guard::check_read(old, new, &read, who, &prot)
            .map_err(|guard::Refused(m)| ApiError::forbidden(m))?;
        valid.map_or_else(|e| Err(Against::Invalid(e.to_string())), |_| Ok(()))
    };
    // Seconds for the largest documents: not on a thread that answers
    // everybody else's requests.
    let judged = tokio::task::spawn_blocking(judged).await;
    let owners = |guard::Refused(m)| ApiError::forbidden(owner_hint(a, m));
    match judged.map_err(|_| ApiError::new(500, "The change could not be checked."))? {
        Err(Against::Refused(e)) if e.status.as_u16() == 403 => {
            return Err(owners(guard::Refused(e.message)).into());
        }
        judged => judged?,
    }
    if !who.owner {
        // What the names among the new upstream targets resolve to: a name
        // for this machine or a metadata address is refused like the
        // address itself.
        let old = old.map(|d| &**d);
        (st.resolver.check_added(old, new).await).map_err(owners)?;
    }
    Ok(())
}

/// A refusal kept to owners, with what counts as one ([`Actor::is_owner`]):
/// an owner signed in, or an owner's API token that also has the
/// `settings` scope. An owner whose token lacks that scope is told so,
/// since the account alone looks like enough.
fn owner_hint(a: &Actor, m: String) -> String {
    if !m.contains("only an owner") {
        return m;
    }
    if a.user.role == crate::rbac::Role::Owner && a.session.is_none() {
        format!(
            "{m}. This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in"
        )
    } else {
        format!(
            "{m}. That needs an owner account: signed in, or an owner's API token with the `settings` scope"
        )
    }
}

/// Records a change this actor was refused (best effort: the refusal is
/// what the caller gets, whether or not the row could be written).
async fn refused(st: &Shared, a: &Actor, action: &str, target: &str, e: &ApiError) {
    st.store
        .audit_best_effort(
            &a.name(),
            action,
            target,
            json!({"status": e.status.as_u16(), "reason": e.message}),
            &a.ip,
        )
        .await;
}

/// What went wrong between the panel and what it drives, for the caller; the
/// log has it with the paths.
fn without_paths(m: String) -> String {
    let shown = super::hide_paths(&m);
    if shown == m {
        return m;
    }
    tracing::warn!(error = %m, "the gateway or the web application firewall could not be asked");
    shown.into_owned()
}

pub(super) fn apply_error(e: ApplyError) -> ApiError {
    match e {
        ApplyError::Conflict { .. } | ApplyError::Managed(_) => ApiError::new(409, e.to_string()),
        ApplyError::Invalid(_) => ApiError::new(422, e.to_string()),
        ApplyError::Refused(_) => ApiError::new(422, e.to_string()),
        ApplyError::Waf(_) => ApiError::new(422, without_paths(e.to_string())),
        ApplyError::WafStale(_) => ApiError::new(503, without_paths(e.to_string())),
        ApplyError::Gateway(m) => ApiError::new(502, without_paths(m)),
        ApplyError::Store(s) => s.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    health_rollback: Option<super::health::Policy>,
    /// Kept as text until it passed the typed check.
    document: Box<serde_json::value::RawValue>,
    /// The version the editor started from.
    base: Option<i64>,
    #[serde(default)]
    note: String,
    /// Run every check of the apply that changes nothing (authorization,
    /// validation, the version it starts from, the served releases, the
    /// WAF without loading it) and stop before anything is recorded or
    /// sent to the gateway or the WAF.
    #[serde(default)]
    dry_run: bool,
}

async fn config_apply(
    st: Shared,
    a: Actor,
    req: HttpRequest,
    payload: web::Payload,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let (bytes, _slot) = document_body(&req, payload, &APPLY_SLOTS).await?;
    let body: Apply = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::bad(format!("bad request body: {e}")))?;
    drop(bytes);
    let raw = body.document.get();
    let mut doc: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| ApiError::bad(e.to_string()))?;
    // An ordinary apply holds the apply lock from here on: the document the
    // guard compares with is the one this apply replaces, and no other
    // writer gets in between. An apply with a health window takes the lock
    // itself, refuses another current version than `base` and judges the
    // change again under it; here it is judged against `base`.
    let lock = match body.health_rollback {
        None => Some(st.store.lock_apply().await),
        Some(_) => None,
    };
    let old = match (&lock, body.base) {
        (None, Some(base)) => stored_document(&st, base).await?,
        _ => current_document(&st).await?,
    };
    let kept = keep_hidden(raw.as_bytes(), old.as_deref(), &mut doc);
    let doc = Arc::new(doc);
    let judged = async {
        let as_text = |t: serde_json::Result<String>| t.map_err(|e| ApiError::bad(e.to_string()));
        // What was sent, with the kept paths put back.
        let sent = match kept? {
            true => as_text(serde_json::to_string(&*doc))?.into(),
            false => std::borrow::Cow::Borrowed(raw),
        };
        match judge(&st, &a, old.as_ref(), &doc).await {
            // What was sent may still be refused where what was made of it is
            // not: with a field that is there twice.
            Ok(()) if versions::read(&sent).await.is_ok() => {
                as_text(serde_json::to_string_pretty(&*doc))
            }
            // Not pretty-printed (only a valid one's depth is bounded): it
            // goes on as sent, and the apply refuses it with every error at
            // its path.
            Ok(()) | Err(Against::Invalid(_)) => Ok(sent.into_owned()),
            Err(Against::Refused(e)) => Err(e),
        }
    };
    let text = match judged.await {
        Ok(text) => text,
        Err(e) => {
            drop(lock);
            refused(&st, &a, "config.apply_refused", "", &e).await;
            return Err(e);
        }
    };
    drop(doc);
    if body.dry_run {
        let checked = async {
            (versions::read(&text).await)
                .map_err(|e| apply_error(ApplyError::Invalid(e.to_string())))?;
            let current = st.store.current_version().await?;
            if current != body.base {
                return Err(apply_error(ApplyError::Conflict {
                    current: current.unwrap_or(0),
                }));
            }
            let unchanged = old
                .as_ref()
                .is_some_and(|o| versions::same_document(&o.to_string(), &text));
            // The apply's later steps in check-only form (sites, WAF); what
            // only the real apply can find out is named in `not_checked`.
            let checked = versions::dry_run(&st.store, &st.gateway, &text)
                .await
                .map_err(apply_error)?;
            Ok((current, unchanged, checked))
        }
        .await;
        drop(lock);
        // Recorded like an apply: what a dry run found out (its WAF checks
        // included) is in the audit log with who asked.
        let detail = match &checked {
            Ok((current, unchanged, c)) => json!({
                "note": body.note, "base": body.base, "ok": true, "version": current,
                "unchanged": unchanged, "not_checked": c.not_checked, "warnings": c.warnings,
            }),
            Err(e) => json!({
                "note": body.note, "base": body.base, "ok": false,
                "status": e.status.as_u16(), "reason": e.message,
            }),
        };
        st.store
            .audit_best_effort(&a.name(), "config.dry_run", "", detail, &a.ip)
            .await;
        let (current, unchanged, checked) = checked?;
        return Ok(HttpResponse::Ok().json(json!({
            "dry_run": true, "version": current, "unchanged": unchanged,
            "not_checked": checked.not_checked, "warnings": checked.warnings,
        })));
    }
    if let Some(policy) = body.health_rollback {
        let id = super::health::apply(&st, &a, &text, body.base, &body.note, policy).await?;
        return Ok(HttpResponse::Ok().json(json!({
            "version": id, "unchanged": Some(id) == body.base,
            "waf_sync": waf_sync(&st, &a), "health_rollback": policy,
        })));
    }
    let id = versions::apply_locked(
        &st.store,
        &st.gateway,
        &text,
        body.base,
        &a.name(),
        &body.note,
    )
    .await
    .map_err(apply_error)?;
    drop(lock);
    // The running document sent again: no version was recorded.
    Ok(HttpResponse::Ok().json(json!({
        "version": id, "unchanged": Some(id) == body.base, "waf_sync": waf_sync(&st, &a),
    })))
}

/// Where the WAF's configuration stands after an apply (`not_managed`
/// when this panel manages none), for the apply's answer. Where the WAF is
/// reached is an owner's to know.
pub(super) fn waf_sync(st: &Shared, a: &Actor) -> serde_json::Value {
    let mut sync = json!(st.gateway.waf().map(|w| w.status()).unwrap_or_default());
    if !a.is_owner() {
        super::hide_error_paths(&mut sync);
    }
    sync
}

/// Two PEMs of 64 KiB, escaped as JSON, plus the other fields.
const CERT_IMPORT_BODY_LIMIT: usize = 3 * 64 * 1024;

/// The running document and its stored version (planning endpoints).
pub(super) async fn running_document(st: &Shared) -> ApiResult<(i64, serde_json::Value)> {
    let id = versions::adopt_running(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?
        .ok_or_else(|| ApiError::new(409, "Apply a gateway configuration first."))?;
    let doc: serde_json::Value = st
        .store
        .version_document(id)
        .await?
        .as_deref()
        .and_then(|d| serde_json::from_str(d).ok())
        .ok_or_else(|| ApiError::new(409, "The current configuration cannot be read."))?;
    Ok((id, doc))
}

/// What a plan changes, as its caller may read it: for everyone but
/// owners the paths of secret files are hidden in both documents before
/// they are compared, so no `old` or `new` value of a change carries one
/// (a change that only moves such a file is then no change to them).
fn plan_changes(
    owner: bool,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Vec<crate::cli::Change> {
    if owner {
        return crate::cli::diff(before, after);
    }
    let (mut before, mut after) = (before.clone(), after.clone());
    guard::hide_secret_paths(&mut before);
    guard::hide_secret_paths(&mut after);
    crate::cli::diff(&before, &after)
}

/// A planned document as clients preview and apply it.
fn plan_answer(
    a: &Actor,
    id: i64,
    before: &serde_json::Value,
    after: serde_json::Value,
    notes: Vec<String>,
    extra: serde_json::Value,
) -> ApiResult<HttpResponse> {
    let bytes = serde_json::to_vec(&after).map_err(|e| ApiError::bad(e.to_string()))?;
    let error = ployrix_gateway_config::GatewayConfig::from_json(&bytes)
        .err()
        .map(|e| e.to_string());
    let changes = plan_changes(a.is_owner(), before, &after);
    // The plan holds the running document: shown as the caller may read it
    // (applied as it is, the hidden paths are kept).
    let mut after = after;
    view(a, &mut after);
    let mut out = json!({
        "version": id,
        "changes": changes,
        "document": after,
        "notes": notes,
        "valid": error.is_none(),
        "error": error,
    });
    if let (Some(o), Some(x)) = (out.as_object_mut(), extra.as_object()) {
        o.extend(x.clone());
    }
    Ok(HttpResponse::Ok().json(out))
}

/// [`plan_answer`], with what the apply would have against this caller in
/// `refused`. Whoever may not apply a plan hears so now, not after reading
/// it, and may still show it to somebody who can.
async fn judged_plan_answer(
    st: &Shared,
    a: &Actor,
    id: i64,
    before: serde_json::Value,
    after: serde_json::Value,
    notes: Vec<String>,
    mut extra: serde_json::Value,
) -> ApiResult<HttpResponse> {
    let (before, after) = (Arc::new(before), Arc::new(after));
    extra["refused"] = match judge(st, a, Some(&before), &after).await {
        // An invalid one is shown with its error.
        Ok(()) | Err(Against::Invalid(_)) => json!(null),
        Err(Against::Refused(e)) if e.status.is_client_error() => json!(e.message),
        Err(Against::Refused(e)) => return Err(e),
    };
    plan_answer(a, id, &before, Arc::unwrap_or_clone(after), notes, extra)
}

/// Every certificate the gateway serves, with what the certificate says
/// (names, issuer, validity) and ACME state. Never key material.
async fn certificates(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut answer = st.gateway.get("/certificates").await;
    super::for_reader(&a, &mut answer);
    relay(answer)
}

/// Asks the gateway to renew an ACME certificate now. Audited.
async fn certificate_renew(
    st: Shared,
    a: Actor,
    name: web::Path<String>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Certificates)?;
    let name = name.into_inner();
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(ApiError::bad("not a certificate name"));
    }
    let answer = st
        .gateway
        .call(http::Method::POST, &format!("/acme/renew/{name}"), None)
        .await;
    let ok = matches!(&answer, Ok(r) if r.status.is_success());
    st.store
        .audit(
            &a.name(),
            if ok {
                "certificate.renew_requested"
            } else {
                "certificate.renew_refused"
            },
            &name,
            json!({}),
            &a.ip,
        )
        .await?;
    match answer {
        Ok(r) if r.status.is_success() => {
            Ok(HttpResponse::Accepted().json(json!({"queued": name})))
        }
        Ok(r) if r.status == http::StatusCode::NOT_FOUND => Err(ApiError::new(
            404,
            r.json()["error"]
                .as_str()
                .unwrap_or("no such ACME certificate")
                .to_owned(),
        )),
        other => relay(other),
    }
}

/// Stores a PEM pair through the gateway (checked: key matches, valid now)
/// and answers a plan that points a `certificates` entry at it. Nothing is
/// applied: the client applies the plan with `base`. The key is never
/// logged, audited or returned.
async fn certificate_import(
    st: Shared,
    a: Actor,
    payload: web::Payload,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    a.need(Permission::Certificates)?;
    let req: crate::certs::ImportRequest = json_body(payload, CERT_IMPORT_BODY_LIMIT).await?;
    let (id, doc) = running_document(&st).await?;
    let bytes = serde_json::to_vec(&crate::certs::gateway_body(&req))
        .map_err(|e| ApiError::bad(e.to_string()))?;
    let answer = st
        .gateway
        .call(http::Method::POST, "/certificates/import", Some(bytes))
        .await
        .map_err(|e| ApiError::unreachable(&e))?;
    let stored = answer.json();
    if !answer.status.is_success() {
        let why = stored["error"]
            .as_str()
            .unwrap_or("the gateway refused the certificate");
        st.store
            .audit(
                &a.name(),
                "certificate.import_refused",
                &req.name,
                json!({"error": why}),
                &a.ip,
            )
            .await?;
        return Err(ApiError::new(
            if answer.status.is_client_error() {
                422
            } else {
                502
            },
            why.to_owned(),
        ));
    }
    let names: Vec<String> = stored["certificate"]["names"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let (cert_path, key_path) = (
        stored["cert_path"].as_str().unwrap_or_default(),
        stored["key_path"].as_str().unwrap_or_default(),
    );
    // From here on the pair is on disk: whatever fails removes it again,
    // so a refused import never leaves a key behind.
    let planned = crate::certs::hosts(&names, req.hosts.as_deref()).and_then(|hosts| {
        crate::certs::plan(&doc, &req.name, &hosts, cert_path, key_path, req.default)
    });
    let (after, mut notes) = match planned {
        Ok(p) => p,
        Err(e) => {
            discard_import(&st, key_path).await;
            st.store
                .audit_best_effort(
                    &a.name(),
                    "certificate.import_refused",
                    &req.name,
                    json!({"error": e}),
                    &a.ip,
                )
                .await;
            return Err(ApiError::bad(e));
        }
    };
    if let Some(w) = stored["warnings"].as_array() {
        notes.extend(w.iter().filter_map(|w| w.as_str().map(str::to_owned)));
    }
    if let Err(e) = st
        .store
        .audit(
            &a.name(),
            "certificate.imported",
            &req.name,
            json!({
                "names": names,
                "issuer": stored["certificate"]["issuer"],
                "not_after_unix": stored["certificate"]["not_after_unix"],
            }),
            &a.ip,
        )
        .await
    {
        // An import that cannot be recorded is not offered.
        discard_import(&st, key_path).await;
        return Err(e.into());
    }
    // Pairs imported earlier and never used (plans not applied, refused
    // configurations) go once their grace period is over.
    let later = st.clone();
    actix_web::rt::spawn(async move {
        if let Err(e) = crate::certs::prune_imports(
            &later.store,
            &later.gateway,
            crate::certs::IMPORT_GRACE,
            None,
        )
        .await
        {
            tracing::debug!(error = %e, "certificate import cleanup skipped");
        }
    });
    let extra = json!({"certificate": stored["certificate"]});
    let answer = judged_plan_answer(&st, &a, id, doc, after, notes, extra).await;
    if answer.is_err() {
        discard_import(&st, key_path).await;
    }
    answer
}

/// Removes the folder of a pair the gateway just stored and the panel
/// cannot use (never one a configuration or applied version names: the
/// gateway checks).
async fn discard_import(st: &Shared, key_path: &str) {
    let Some(folder) = std::path::Path::new(key_path)
        .parent()
        .and_then(|p| p.to_str())
    else {
        return;
    };
    if let Err(e) = crate::certs::prune_imports(
        &st.store,
        &st.gateway,
        std::time::Duration::ZERO,
        Some(folder),
    )
    .await
    {
        tracing::warn!(error = %e, "an unused certificate import could not be removed; it goes with the next cleanup");
    }
}

/// `POST /certificates/prune` `{"older_than_seconds"?}`: removes imported
/// pairs that neither the running configuration nor an applied version
/// uses, imported longer ago than that (24 hours by default).
async fn certificate_prune(
    st: Shared,
    a: Actor,
    body: Option<web::Json<Value>>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    a.need(Permission::Certificates)?;
    let secs = body
        .as_ref()
        .and_then(|b| b.get("older_than_seconds"))
        .map(|v| {
            v.as_u64()
                .ok_or_else(|| ApiError::bad("older_than_seconds: a whole number of seconds"))
        })
        .transpose()?
        .unwrap_or(crate::certs::IMPORT_GRACE.as_secs());
    let done = crate::certs::prune_imports(
        &st.store,
        &st.gateway,
        std::time::Duration::from_secs(secs),
        None,
    )
    .await
    .map_err(|e| ApiError::new(502, e))?;
    st.store
        .audit(
            &a.name(),
            "certificate.imports_pruned",
            "certificates",
            json!({"older_than_seconds": secs, "removed": done["removed"], "staging": done["staging"]}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(done))
}

/// The running document with one route set up for an application
/// (`admin::presets`). Applies nothing.
async fn preset_plan(
    st: Shared,
    a: Actor,
    body: web::Json<crate::presets::Request>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let (id, doc) = running_document(&st).await?;
    let mut plan = crate::presets::plan(&doc, &body).map_err(ApiError::bad)?;
    let lacks = folder_lacks(&st, &a, &doc, &plan.document, &body.route).await;
    plan.notes.extend(lacks);
    judged_plan_answer(&st, &a, id, doc, plan.document, plan.notes, json!({})).await
}

/// `GET /middleware-sets`: the sets, each with the routes of the running
/// configuration that carry it unchanged, and the fields a set may hold.
async fn middleware_sets(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let sets = st.store.middleware_sets().await?;
    let running = running_document(&st).await.ok().map(|(_, d)| d);
    let sets: Vec<serde_json::Value> = sets
        .into_iter()
        .map(|s| {
            let used_by = running
                .as_ref()
                .map(|d| crate::middleware_sets::matches(d, &s.middlewares));
            let mut v = serde_json::to_value(&s).unwrap_or_default();
            v["used_by"] = json!(used_by);
            // Request header values may carry upstream credentials: hidden
            // from readers who cannot change the configuration, as in
            // `GET /config`.
            if !a.permissions.contains(&Permission::ConfigWrite) {
                guard::redact(&mut v["middlewares"]);
            }
            v
        })
        .collect();
    let fields: Vec<serde_json::Value> = crate::middleware_sets::FIELDS
        .iter()
        .map(|(f, l)| json!({"field": f, "label": l}))
        .collect();
    Ok(HttpResponse::Ok().json(json!({"sets": sets, "fields": fields})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    #[serde(default)]
    description: String,
    middlewares: serde_json::Value,
}

/// `PUT /middleware-sets/{name}`: creates or replaces a set. Routes that
/// carry the old version keep it until the set is applied to them again.
async fn middleware_set_put(
    st: Shared,
    a: Actor,
    name: web::Path<String>,
    body: web::Json<SetBody>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let name = name.into_inner();
    crate::middleware_sets::check_name(&name).map_err(|e| ApiError::bad(e.0))?;
    let stored = crate::middleware_sets::check(&body.description, &body.middlewares)
        .map_err(|e| ApiError::bad(e.0))?;
    if !st
        .store
        .put_middleware_set(&name, &body.description, &stored, &a.name())
        .await?
    {
        return Err(ApiError::new(
            409,
            format!(
                "the panel keeps at most {} middleware sets",
                crate::middleware_sets::MAX_SETS
            ),
        ));
    }
    let fields: Vec<&String> = stored
        .as_object()
        .map(|o| o.keys().collect())
        .unwrap_or_default();
    st.store
        .audit(
            &a.name(),
            "middleware_set.save",
            &name,
            json!({"fields": fields}),
            &a.ip,
        )
        .await?;
    let set = st.store.middleware_set(&name).await?;
    Ok(HttpResponse::Ok().json(set))
}

/// `DELETE /middleware-sets/{name}`: routes keep the middlewares they got.
async fn middleware_set_delete(
    st: Shared,
    a: Actor,
    name: web::Path<String>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let name = name.into_inner();
    if !st.store.delete_middleware_set(&name).await? {
        return Err(ApiError::new(404, format!("no middleware set {name}")));
    }
    st.store
        .audit(&a.name(), "middleware_set.delete", &name, json!({}), &a.ip)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPlanBody {
    routes: Vec<String>,
}

/// `POST /middleware-sets/{name}/plan`: the running document with the
/// set's fields written into the chosen routes, validated and compared,
/// nothing applied (clients apply it with `PUT /config` and `base`).
async fn middleware_set_plan(
    st: Shared,
    a: Actor,
    name: web::Path<String>,
    body: web::Json<SetPlanBody>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let name = name.into_inner();
    let set = st
        .store
        .middleware_set(&name)
        .await?
        .ok_or_else(|| ApiError::new(404, format!("no middleware set {name}")))?;
    let (id, doc) = running_document(&st).await?;
    let plan = crate::middleware_sets::plan(&doc, &name, &set.middlewares, &body.routes)
        .map_err(|e| ApiError::bad(e.0))?;
    judged_plan_answer(&st, &a, id, doc, plan.document, plan.notes, json!({})).await
}

/// A canary step on an upstream: the running document with the target
/// weights for the share (`admin::rollout`); applied with `PUT /config`.
async fn rollout_plan(
    st: Shared,
    a: Actor,
    body: web::Json<crate::rollout::Request>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let (id, doc) = running_document(&st).await?;
    let plan = crate::rollout::plan(&doc, &body).map_err(ApiError::bad)?;
    let extra = json!({"share": plan.share});
    judged_plan_answer(&st, &a, id, doc, plan.document, plan.notes, extra).await
}

/// Largest configuration document the panel takes. The actor is checked
/// before the body is read, so only signed-in writers can send this much.
/// Further gateway nodes and what each runs against the running version.
async fn nodes_list(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut nodes = crate::nodes::states(&st.store).await?;
    if !a.is_owner() {
        nodes
            .iter_mut()
            .for_each(crate::nodes::NodeState::without_places);
    }
    let version = st.store.current_version().await?;
    // Who invited which server is for those who can.
    let invites = match a.need(Permission::Settings) {
        Ok(()) => st.store.invites().await?,
        Err(_) => Vec::new(),
    };
    Ok(HttpResponse::Ok().json(json!({"version": version, "nodes": nodes, "invites": invites})))
}

#[derive(Deserialize)]
struct NodeInvite {
    name: String,
    address: String,
}

/// A single-use invite for a remote node (no file on this host is named:
/// the node makes its own key and the token is derived, ADR-G0013). The
/// code is in this answer only.
async fn nodes_invite(
    req: HttpRequest,
    st: Shared,
    a: Actor,
    body: web::Json<NodeInvite>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    a.need_recent_auth()?;
    // The panel connects to a node's address on its own schedule: for an
    // account that is not an owner the address is judged like an upstream
    // target (not this machine, link-local or a metadata address, by what
    // is written and by what a name resolves to).
    if !a.is_owner()
        && let Err(guard::Refused(m)) = st.resolver.check_address(body.address.trim()).await
    {
        let e = ApiError::forbidden(m);
        refused(&st, &a, "nodes.invite_refused", body.name.trim(), &e).await;
        return Err(e);
    }
    let (code, expires) = st
        .store
        .invite_node(body.name.trim(), body.address.trim(), &a.name())
        .await
        .map_err(enroll_error)?;
    st.store
        .audit(
            &a.name(),
            "nodes.invite",
            body.name.trim(),
            json!({"address": body.address.trim(), "expires_at": expires}),
            &super::client_ip(&req, &st.panel),
        )
        .await?;
    Ok(HttpResponse::Created()
        .insert_header(("cache-control", "no-store"))
        .json(json!({"name": body.name.trim(), "code": code, "expires_at": expires})))
}

/// Removes a node; a remote node's certificates are revoked at once.
async fn nodes_remove(
    req: HttpRequest,
    st: Shared,
    a: Actor,
    name: web::Path<String>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    let name = name.into_inner();
    crate::nodes::check_name(&name).map_err(|m| ApiError::new(400, m))?;
    let _one_at_a_time = st.store.lock_apply().await;
    if !st.store.delete_node(&name).await? {
        return Err(ApiError::new(404, "no such node or invite"));
    }
    st.store
        .audit(
            &a.name(),
            "nodes.remove",
            &name,
            json!({}),
            &super::client_ip(&req, &st.panel),
        )
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Deserialize)]
struct NodeRequest {
    name: String,
    nonce: String,
    csr: String,
    proof: String,
}

fn enroll_error(e: crate::nodes::EnrollError) -> ApiError {
    match e {
        crate::nodes::EnrollError::Denied => ApiError::new(403, e.to_string()),
        crate::nodes::EnrollError::Bad(m) => ApiError::new(400, m),
        crate::nodes::EnrollError::Store(e) => e.into(),
    }
}

/// `enroll` or `renew`: throttled per address like sign-ins.
async fn node_request(
    req: HttpRequest,
    st: Shared,
    body: web::Json<NodeRequest>,
    renew: bool,
) -> ApiResult<HttpResponse> {
    let ip = super::client_ip(&req, &st.panel);
    let key = format!("node-enroll:{}", super::throttle_address(&ip));
    super::auth::reserve(&st, &[&key]).await?;
    let b = body.into_inner();
    crate::nodes::check_name(&b.name).map_err(|m| ApiError::new(400, m))?;
    let r = if renew {
        st.store
            .renew_node(&b.name, &b.nonce, &b.csr, &b.proof)
            .await
    } else {
        st.store
            .enroll_node(&b.name, &b.nonce, &b.csr, &b.proof)
            .await
    };
    let action = if renew { "nodes.renew" } else { "nodes.enroll" };
    match r {
        Ok(g) => {
            super::auth::clear(&st, &[&key]).await?;
            st.store
                .audit(
                    &format!("node:{}", b.name),
                    action,
                    &b.name,
                    json!({"not_after": g.not_after}),
                    &ip,
                )
                .await?;
            Ok(HttpResponse::Ok()
                .insert_header(("cache-control", "no-store"))
                .json(g))
        }
        Err(e) => {
            st.store
                .audit_best_effort(
                    &format!("node:{}", b.name),
                    &format!("{action}_denied"),
                    &b.name,
                    json!({"reason": e.to_string()}),
                    &ip,
                )
                .await;
            Err(enroll_error(e))
        }
    }
}

async fn nodes_enroll(
    req: HttpRequest,
    st: Shared,
    body: web::Json<NodeRequest>,
) -> ApiResult<HttpResponse> {
    node_request(req, st, body, false).await
}

async fn nodes_renew(
    req: HttpRequest,
    st: Shared,
    body: web::Json<NodeRequest>,
) -> ApiResult<HttpResponse> {
    node_request(req, st, body, true).await
}

/// Pushes the running version to the nodes that do not run it.
async fn nodes_sync(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let mut steps = crate::nodes::reconcile(&st.store, &a.name()).await?;
    if !a.is_owner() {
        for e in steps.iter_mut().filter_map(|s| s.error.as_mut()) {
            *e = super::hide_paths(e).into_owned();
        }
    }
    Ok(HttpResponse::Ok().json(json!({"steps": steps})))
}

const DOCUMENT_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Whole-document bodies being applied at once: each may hold 16 MiB.
static APPLY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// Same, for validation, which a reader may ask for: its own slots, so
/// readers can never keep a writer from applying.
static VALIDATE_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// How long a caller waits for a free slot before it is refused (429).
const DOCUMENT_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a document body may take to arrive once its slot is taken.
const DOCUMENT_BODY_TIME: std::time::Duration = std::time::Duration::from_secs(30);

/// A whole-document body: read only after the caller's permission was
/// checked (the handler calls this after `need`), as JSON, at most
/// [`DOCUMENT_BODY_LIMIT`] within [`DOCUMENT_BODY_TIME`], holding one of
/// `slots` until the returned permit is dropped. A caller waits at most
/// [`DOCUMENT_SLOT_WAIT`] for a slot, then is refused (429); slow senders
/// cannot keep one longer than [`DOCUMENT_BODY_TIME`].
async fn document_body(
    req: &HttpRequest,
    payload: web::Payload,
    slots: &'static tokio::sync::Semaphore,
) -> ApiResult<(bytes::Bytes, tokio::sync::SemaphorePermit<'static>)> {
    let json = req
        .headers()
        .get(actix_web::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(ApiError::new(415, "Send the document as application/json."));
    }
    let busy = || {
        ApiError::new(
            429,
            "Other configuration documents are being sent right now; try again in a moment.",
        )
    };
    let slot = tokio::time::timeout(DOCUMENT_SLOT_WAIT, slots.acquire())
        .await
        .map_err(|_| busy())?
        .map_err(|_| ApiError::new(503, "The panel is shutting down."))?;
    let read = payload.to_bytes_limited(DOCUMENT_BODY_LIMIT);
    let bytes = match tokio::time::timeout(DOCUMENT_BODY_TIME, read).await {
        Err(_) => {
            return Err(ApiError::new(
                408,
                format!(
                    "The document did not arrive within {} seconds.",
                    DOCUMENT_BODY_TIME.as_secs()
                ),
            ));
        }
        Ok(Ok(Ok(b))) => b,
        Ok(Ok(Err(e))) => return Err(ApiError::bad(format!("bad request body: {e}"))),
        Ok(Err(_)) => {
            return Err(ApiError::new(
                413,
                format!(
                    "The document is larger than {} MiB.",
                    DOCUMENT_BODY_LIMIT >> 20
                ),
            ));
        }
    };
    Ok((bytes, slot))
}

/// A JSON body larger than the default limit, read only after the handler
/// checked the caller's permission (an extractor would read it first, for
/// anyone), at most `limit` bytes within [`DOCUMENT_BODY_TIME`].
async fn json_body<T: serde::de::DeserializeOwned>(
    payload: web::Payload,
    limit: usize,
) -> ApiResult<T> {
    let bytes =
        match tokio::time::timeout(DOCUMENT_BODY_TIME, payload.to_bytes_limited(limit)).await {
            Err(_) => {
                return Err(ApiError::new(
                    408,
                    "The request body did not arrive in time.",
                ));
            }
            Ok(Ok(Ok(b))) => b,
            Ok(Ok(Err(e))) => return Err(ApiError::bad(format!("bad request body: {e}"))),
            Ok(Err(_)) => {
                return Err(ApiError::new(
                    413,
                    format!("The request body is larger than {} KiB.", limit >> 10),
                ));
            }
        };
    serde_json::from_slice(&bytes).map_err(|e| ApiError::bad(format!("bad request body: {e}")))
}

const MIGRATE_BODY_LIMIT: usize = 2 * crate::migrate::MAX_TEXT + 4096;

/// Another proxy's configuration as gateway routes: the plan and a report
/// of what was not converted. Nothing is applied.
async fn migrate_plan(st: Shared, a: Actor, payload: web::Payload) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let body: crate::migrate::Request = json_body(payload, MIGRATE_BODY_LIMIT).await?;
    let (id, doc) = running_document(&st).await?;
    // Advice that whoever asks can follow.
    let advice = |why: &str| match a.is_owner() {
        true => why.to_owned(),
        false => crate::domains::for_no_owner(why),
    };
    // Converting is CPU work (bounded by `MAX_WORK`): off the async workers.
    let plan = web::block(move || crate::migrate::plan(&doc, &body).map(|p| (p, doc)))
        .await
        .map_err(|_| ApiError::new(503, "The conversion was interrupted."))?;
    let (plan, doc) = plan.map_err(|why| ApiError::bad(advice(&why)))?;
    if plan.document["acme"]["certificates"] != doc["acme"]["certificates"] {
        a.need(Permission::Certificates)?;
    }
    let mut report = plan.report;
    for left in report["not_converted"].as_array_mut().into_iter().flatten() {
        if let Some(why) = left["reason"].as_str() {
            left["reason"] = json!(advice(why));
        }
    }
    let extra = json!({"report": report});
    judged_plan_answer(&st, &a, id, doc, plan.document, plan.notes, extra).await
}

/// `POST /domains/plan`: the running document with a domain added by the
/// wizard's engine ([`crate::domains`]), validated and compared, nothing
/// applied. The caller applies it with `PUT /config` and the returned
/// `version` as `base`, through the usual guards and audit. `warnings` says
/// what DNS still lacks and the folder of a site made of files, `url` where
/// the site is visited, and `local_only` whether nobody but this machine
/// reaches it there.
async fn domain_plan(
    st: Shared,
    a: Actor,
    body: web::Json<crate::domains::Request>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    if body.https {
        a.need(Permission::Certificates)?;
    }
    let mut request = body.into_inner();
    let (id, doc) = running_document(&st).await?;
    let before = Arc::new(doc);
    let (mut after, mut notes, mut names) = planned_domain(&st, &a, &before, &request).await?;
    // DNS is asked for what the account may set up, and for nothing else.
    let mut dns =
        (crate::domains::Dns::ask(&request, &st.resolver).await).map_err(ApiError::bad)?;
    // (Only a certificate would wait for the twin.)
    if request.https
        && let Some(said) = dns.without_missing_twin(&mut request, &before)
    {
        (after, notes, names) = planned_domain(&st, &a, &before, &request).await?;
        notes.push(said);
    }
    // (And only a certificate's issuer has to reach the names.)
    let issuer = if request.https { &*after } else { &Value::Null };
    let mut warnings = dns.warnings(issuer, a.is_owner());
    // (One that is over is there in the document, too.)
    if request.https
        && let Ok(answer) = st.gateway.get("/certificates").await
        && answer.status.is_success()
    {
        let now = u64::try_from(crate::store::now()).unwrap_or(0);
        let faults = crate::domains::faults_of_certificates(&names, &answer.json(), now);
        warnings.extend(faults);
    }
    // The gateway beside a panel in a container is in one too.
    let contained = ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|mark| std::path::Path::new(mark).exists());
    if contained {
        warnings.extend(crate::domains::in_a_container(&request));
    }
    let visited = names
        .first()
        .map(|name| visited_at(&after, name, request.https, contained));
    let (url, inside) = visited.unzip();
    let inside = inside.unwrap_or_default();
    // (Of HTTPS the plan says it itself.)
    if !request.https && !inside.is_empty() {
        notes.push(format!(
            "plain HTTP listens on this machine's own address only ({}): nobody else reaches it unless something here passes it on",
            inside.join(", ")
        ));
    }
    let extra = json!({
        "warnings": warnings,
        "names": names,
        "url": url,
        "local_only": !inside.is_empty(),
    });
    let extra = with_its_folder(&st, &a, &before, &after, extra).await;
    plan_answer(&a, id, &before, Arc::unwrap_or_clone(after), notes, extra)
}

/// What a domain's plan says besides, with what the folder of its site lacks
/// among the `warnings`.
async fn with_its_folder(
    st: &Shared,
    a: &Actor,
    before: &Value,
    after: &Value,
    mut extra: Value,
) -> Value {
    let name = extra["names"][0].as_str();
    if let Some(id) = name.and_then(|name| crate::domains::route_of(after, name))
        && let Some(lacks) = folder_lacks(st, a, before, after, id).await
        && let Some(warnings) = extra["warnings"].as_array_mut()
    {
        warnings.push(json!(lacks));
    }
    extra
}

/// What keeps visitors from the folder that route `id` of `after` answers
/// from, as the gateway finds it. Only an account that may make this change
/// hears it: what is at a path of that machine is nobody else's to know.
async fn folder_lacks(
    st: &Shared,
    a: &Actor,
    before: &Value,
    after: &Value,
    id: &str,
) -> Option<String> {
    let mut routes = after["routes"].as_array()?.iter();
    let site = crate::folders::Site::of(routes.find(|r| r["id"] == id)?)?;
    let (old, new) = (Arc::new(before.clone()), Arc::new(after.clone()));
    judge(st, a, Some(&old), &new).await.ok()?;
    site.problem(&st.gateway).await
}

/// Where visitors find a site of the document: its address, with the port of
/// its listeners where that is not the usual one. And the listeners when all
/// of them are on this machine's own address, which nobody else reaches.
fn visited_at(doc: &Value, name: &str, https: bool, contained: bool) -> (String, Vec<String>) {
    let (scheme, usual) = if https { ("https", 443) } else { ("http", 80) };
    fn list(v: &Value) -> impl Iterator<Item = &Value> {
        v.as_array().into_iter().flatten()
    }
    let serves = |listener: &Value| {
        list(&doc["routes"]).any(|r| {
            list(&r["hosts"]).any(|host| host == name)
                && list(&r["listeners"]).any(|on| *on == listener["name"])
        })
    };
    let (inside, outside): (Vec<_>, Vec<_>) = list(&doc["listeners"])
        .filter(|l| l["protocol"] == scheme && serves(l))
        .filter_map(|l| {
            let address: SocketAddr = l["address"].as_str()?.parse().ok()?;
            Some((l["name"].as_str()?.to_owned(), address))
        })
        .partition(|(_, address)| address.ip().is_loopback());
    // Not the port of a listener that something else passes visitors on to:
    // a container's ports are mapped, and one of this machine's own address
    // is behind another server. (0 is one that the system chooses.)
    let mut ports = outside.iter().map(|(_, address)| address.port());
    let port = match ports.clone().next() {
        Some(port) if !contained && port != 0 && ports.all(|p| p != usual) => format!(":{port}"),
        _ => String::new(),
    };
    let alone = inside.into_iter().filter(|_| outside.is_empty());
    (
        format!("{scheme}://{name}{port}/"),
        alone.map(|(name, _)| name).collect(),
    )
}

/// The document with a domain added, what to say about it, and its names.
/// Whoever may not apply it hears so now, not after reading the plan.
async fn planned_domain(
    st: &Shared,
    a: &Actor,
    before: &Arc<serde_json::Value>,
    request: &crate::domains::Request,
) -> ApiResult<(Arc<serde_json::Value>, Vec<String>, Vec<String>)> {
    let plan = crate::domains::plan(before, request).map_err(|why| {
        ApiError::bad(if a.is_owner() {
            why
        } else {
            crate::domains::for_no_owner(&why)
        })
    })?;
    let after = Arc::new(plan.document);
    match judge(st, a, Some(before), &after).await {
        // An invalid one is shown with its error.
        Ok(()) | Err(Against::Invalid(_)) => Ok((after, plan.notes, plan.names)),
        Err(Against::Refused(e)) => Err(e),
    }
}

/// Checks a document without applying it.
async fn config_validate(
    st: Shared,
    a: Actor,
    req: HttpRequest,
    payload: web::Payload,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    // Parsed straight into the typed document: no JSON tree is built.
    let (mut bytes, _slot) = document_body(&req, payload, &VALIDATE_SLOTS).await?;
    // A document read by someone who is not an owner holds markers in the
    // place of secret-file paths: checked as it would be applied, with the
    // stored paths. A marker that stands for nothing is left as it is and
    // reported by the check below (or by the apply).
    if guard::may_hold_hidden(&bytes)
        && let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(&bytes)
    {
        let old = current_document(&st).await?;
        if guard::restore_secret_paths(old.as_deref(), &mut doc).is_ok()
            && let Ok(b) = serde_json::to_vec(&doc)
        {
            bytes = b.into();
        }
    }
    // The checks of a large document take seconds: not on a worker that
    // answers everybody else's requests.
    let read = move || ployrix_gateway_config::GatewayConfig::from_json(&bytes);
    let read = tokio::task::spawn_blocking(read).await;
    match read.map_err(|e| ApiError::new(500, e.to_string()))? {
        Ok(doc) => {
            let warnings: Vec<_> = doc
                .warnings()
                .iter()
                .map(|e| json!({"path": e.path, "message": e.message}))
                .collect();
            Ok(HttpResponse::Ok().json(json!({"valid": true, "warnings": warnings})))
        }
        // Every rule broken, each at its path (`routes[0].hosts`), so the
        // editor can list them and move to each one.
        Err(ployrix_gateway_config::ParseError::Invalid(v)) => {
            let errors: Vec<_> =
                v.0.iter()
                    .map(|e| json!({"path": e.path, "message": e.message}))
                    .collect();
            let error = ployrix_gateway_config::ParseError::Invalid(v).to_string();
            let mut answer = json!({"valid": false, "errors": errors});
            // Refused for a module this build lacks: the step that ends it.
            if let Some(hint) = super::way_out(&error) {
                answer["hint"] = json!(hint);
            }
            answer["error"] = json!(error);
            Ok(HttpResponse::Ok().json(answer))
        }
        Err(e) => {
            Ok(HttpResponse::Ok()
                .json(json!({"valid": false, "error": e.to_string(), "errors": []})))
        }
    }
}

/// What a route (as the editor has it, not yet applied) runs and in which
/// order, with the problems of its middleware order and switches: the
/// gateway's own phase model, so the preview is what the gateway does.
async fn config_pipeline(a: Actor, body: web::Json<Value>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let route: ployrix_gateway_config::Route = match serde_json::from_value(body.into_inner()) {
        Ok(r) => r,
        Err(e) => {
            return Ok(HttpResponse::Ok().json(json!({
                "pipeline": [],
                "errors": [{"path": "", "message": e.to_string()}],
                "warnings": [],
            })));
        }
    };
    let errors: Vec<_> =
        match ployrix_gateway_config::GatewayConfig::validate_middlewares(&route.middlewares) {
            Ok(()) => Vec::new(),
            Err(v) => {
                v.0.iter()
                    .map(|e| json!({"path": e.path, "message": e.message}))
                    .collect()
            }
        };
    let warnings: Vec<_> = route
        .middlewares
        .order_warnings()
        .iter()
        .map(|e| json!({"path": e.path, "message": e.message}))
        .collect();
    Ok(HttpResponse::Ok().json(json!({
        "pipeline": route.pipeline(),
        "errors": errors,
        "warnings": warnings,
    })))
}

/// JSON Schema of the configuration document (for the editor's
/// completion), generated from the gateway's own types.
async fn config_schema(a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    static SCHEMA: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let body = SCHEMA.get_or_init(|| {
        serde_json::to_string(&ployrix_gateway_config::json_schema())
            .unwrap_or_else(|_| "{}".into())
    });
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .insert_header(("Cache-Control", "private, max-age=3600"))
        .body(body.clone()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HashRequest {
    password: String,
}

/// A bcrypt hash for a route's basic-auth user, so the panel never puts a
/// plain password into a configuration document.
/// bcrypt cost 12 is a quarter second of CPU: a few per account and
/// minute, two at a time.
async fn basic_auth_hash(
    st: Shared,
    a: Actor,
    body: web::Json<HashRequest>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    if !st
        .store
        .limits
        .basic_auth_hashes
        .allow(&format!("user:{}", a.user.id), crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "too many hashes in a minute; wait and try again",
        ));
    }
    let pw = zeroize::Zeroizing::new(body.into_inner().password);
    // bcrypt reads at most 72 bytes; longer passwords would be cut silently.
    if pw.chars().count() < 8 || pw.len() > 72 || pw.chars().any(char::is_control) {
        return Err(ApiError::bad(
            "a basic-auth password needs 8 to 72 bytes and no control characters",
        ));
    }
    let hash = st
        .store
        .limits
        .bcrypt
        .run(move || bcrypt::hash(pw.as_bytes(), 12))
        .await?
        .map_err(|e| ApiError::new(500, e.to_string()))?;
    Ok(HttpResponse::Ok().json(json!({"hash": hash})))
}

/// The most a preview request may carry: a page of at most 64 KiB with every
/// byte escaped as `\u00XX`, and the rest of the object.
const PREVIEW_BODY_LIMIT: usize = 6 * crate::preview::MAX_PAGE_BYTES + 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    html: String,
    status: u16,
    #[serde(default)]
    host: Option<String>,
}

/// `POST /error-pages/preview`: stores the filled page for this session and
/// returns the address that serves it. Needs what editing the configuration
/// needs, and a browser session (the preview is read with its cookie).
async fn preview_create(st: Shared, a: Actor, payload: web::Payload) -> ApiResult<HttpResponse> {
    use crate::preview;
    a.need(Permission::ConfigWrite)?;
    let body: PreviewRequest = json_body(payload, PREVIEW_BODY_LIMIT).await?;
    let Some(session) = &a.session else {
        return Err(ApiError::forbidden(
            "previews are for the panel: sign in with a browser session",
        ));
    };
    let host = preview::host_of(body.host.as_deref()).map_err(preview_error)?;
    let request_id = preview::request_id();
    let page = preview::fill(&body.html, body.status, &host, &request_id).map_err(preview_error)?;
    let id = st
        .previews
        .put(
            &session.id_hash,
            page,
            std::time::Instant::now(),
            preview::TTL,
        )
        .map_err(preview_error)?;
    Ok(HttpResponse::Ok().json(json!({
        "id": id,
        "request_id": request_id,
        "expires_in": preview::TTL.as_secs(),
    })))
}

fn preview_error(e: crate::preview::PreviewError) -> ApiError {
    match e {
        crate::preview::PreviewError::Invalid(m) => ApiError::bad(m),
        crate::preview::PreviewError::NoRandomness => ApiError::new(500, "no randomness available"),
    }
}

/// `GET /error-pages/preview/{id}`: the page, with a policy of its own. Only
/// the session that made it can read it; anything else is not found.
async fn preview_get(st: Shared, a: Actor, id: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let page = a
        .session
        .as_ref()
        .and_then(|s| st.previews.get(&s.id_hash, &id, std::time::Instant::now()))
        .ok_or_else(|| ApiError::new(404, "this preview does not exist or has expired"))?;
    Ok(HttpResponse::Ok()
        .insert_header(("content-type", "text/html; charset=utf-8"))
        .insert_header((
            "content-security-policy",
            crate::preview::CONTENT_SECURITY_POLICY,
        ))
        .insert_header(("x-content-type-options", "nosniff"))
        .insert_header(("cache-control", "no-store"))
        .insert_header(("x-frame-options", "SAMEORIGIN"))
        .body(page))
}

async fn config_versions(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut versions = st.store.versions(versions::KEEP).await?;
    if !a.is_owner() {
        for e in versions.iter_mut().filter_map(|v| v.error.as_mut()) {
            *e = super::hide_paths(e).into_owned();
        }
    }
    Ok(HttpResponse::Ok().json(json!({
        "current": st.store.current_version().await?,
        "versions": versions,
    })))
}

async fn config_version(st: Shared, a: Actor, id: web::Path<i64>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let doc = st
        .store
        .version_document(*id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let mut doc: serde_json::Value = serde_json::from_str(&doc).unwrap_or(serde_json::Value::Null);
    view(&a, &mut doc);
    Ok(HttpResponse::Ok().json(json!({"id": *id, "document": doc})))
}

#[derive(Deserialize)]
struct Rollback {
    base: Option<i64>,
}

/// Applies an earlier version again (a new version with its document).
async fn config_rollback(
    st: Shared,
    a: Actor,
    id: web::Path<i64>,
    body: web::Json<Rollback>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let doc = st
        .store
        .version_document(*id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let target: serde_json::Value =
        serde_json::from_str(&doc).map_err(|e| ApiError::bad(e.to_string()))?;
    // Judged and applied under one lock: the version the guard compares
    // with is the one this rollback replaces.
    let lock = st.store.lock_apply().await;
    if let Err(e) = guarded(&st, &a, &Arc::new(target)).await {
        drop(lock);
        refused(
            &st,
            &a,
            "config.rollback_refused",
            &format!("version {}", *id),
            &e,
        )
        .await;
        return Err(e);
    }
    let new = versions::apply_locked(
        &st.store,
        &st.gateway,
        &doc,
        body.base,
        &a.name(),
        &format!("rollback to version {}", *id),
    )
    .await
    .map_err(apply_error)?;
    drop(lock);
    Ok(HttpResponse::Ok().json(json!({"version": new, "waf_sync": waf_sync(&st, &a)})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveUnavailable {
    /// The version the caller saw; another current version is a conflict.
    base: Option<i64>,
    /// Only list what would be removed.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /config/remove-unavailable`: removes from the current version
/// exactly the parts that need a module this build lacks (the `ai_gateway`
/// section and the module's switch) and listener `trusted_proxies` that
/// trust nearly every peer (with that listener's `proxy_protocol`; the
/// gateway already serves it trusting no proxy), and turns each route with the `ai`
/// action into one that answers 503 (same matchers and access rules; its
/// id is in `routes_answering_503`), and applies the result as a new
/// version, through the usual guards. Such a route is not deleted: its
/// requests would go to another route. Until then every edit of that
/// version is refused, because the edited document still holds those
/// parts. `dry_run` lists them for everybody who may change the
/// configuration, and changes nothing: `refused` (`status`, `error`) says
/// why this caller's removal would be refused, `not_checked` and `warnings`
/// what only the removal itself finds out.
async fn config_remove_unavailable(
    st: Shared,
    a: Actor,
    body: web::Json<RemoveUnavailable>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let lock = st.store.lock_apply().await;
    let current = st
        .store
        .current_version()
        .await?
        .ok_or_else(|| ApiError::new(409, "Apply a gateway configuration first."))?;
    if body.base.is_some_and(|b| b != current) {
        return Err(apply_error(ApplyError::Conflict { current }));
    }
    let old = current_document(&st)
        .await?
        .ok_or_else(|| ApiError::new(409, "The current configuration cannot be read."))?;
    let (new, removed) = versions::without_unbuilt(&old).map_err(|e| ApiError::new(422, e))?;
    let answering = versions::answering_unavailable(&removed, &new);
    let mut listed = json!({
        "version": current, "removed": removed, "routes_answering_503": answering,
        "applied": false,
    });
    if removed.is_empty() {
        return Ok(HttpResponse::Ok().json(listed));
    }
    let new = Arc::new(new);
    let allowed = guard_change(&st, &a, Some(&old), &new).await;
    let text = serde_json::to_string_pretty(&*new).map_err(|e| ApiError::bad(e.to_string()))?;
    if body.dry_run {
        let checked = match allowed {
            Ok(()) => (versions::dry_run(&st.store, &st.gateway, &text).await).map_err(apply_error),
            Err(e) => Err(e),
        };
        match checked {
            Ok(c) => {
                listed["not_checked"] = json!(c.not_checked);
                listed["warnings"] = json!(c.warnings);
            }
            Err(e) => {
                listed["refused"] = json!({"status": e.status.as_u16(), "error": e.message});
            }
        }
        return Ok(HttpResponse::Ok().json(listed));
    }
    if let Err(e) = allowed {
        drop(lock);
        refused(&st, &a, "config.remove_unavailable_refused", "", &e).await;
        return Err(e);
    }
    let id = versions::apply_locked(
        &st.store,
        &st.gateway,
        &text,
        Some(current),
        &a.name(),
        &format!(
            "removed the parts this build lacks ({} from version {current})",
            removed.len()
        ),
    )
    .await
    .map_err(apply_error)?;
    drop(lock);
    st.store
        .audit_best_effort(
            &a.name(),
            "config.remove_unavailable",
            &format!("version {id}"),
            json!({"from": current, "removed": removed, "routes_answering_503": answering}),
            &a.ip,
        )
        .await;
    Ok(HttpResponse::Ok().json(json!({
        "version": id, "removed": removed, "routes_answering_503": answering,
        "applied": true, "waf_sync": waf_sync(&st, &a),
    })))
}

// ---- Accounts ----

async fn users(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    Ok(HttpResponse::Ok().json(st.store.users().await?))
}

#[derive(Deserialize)]
struct NewUser {
    email: String,
    password: String,
    role: Role,
}

/// A new account; it must set up its second factor at first sign-in.
async fn user_create(st: Shared, a: Actor, body: web::Json<NewUser>) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    a.need_recent_auth()?;
    if !a.user.role.may_grant(body.role) {
        return Err(ApiError::forbidden(
            "you can only give roles below your own",
        ));
    }
    if let Some(p) = crate::accounts::password_problem(&body.password, &body.email) {
        return Err(ApiError::bad(format!("password refused: {p}")));
    }
    super::auth::refuse_breached(&st, &body.password, &a.name(), &a.ip).await?;
    let u = st
        .store
        .create_user(&body.email, &body.password, body.role)
        .await?;
    st.store
        .audit(
            &a.name(),
            "user.created",
            &u.email,
            json!({"role": u.role}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Created().json(u))
}

#[derive(Deserialize)]
struct UserUpdate {
    role: Option<Role>,
    disabled: Option<bool>,
    /// Removes the second factor (the account must enroll again).
    #[serde(default)]
    reset_mfa: bool,
}

/// Refuses to manage the terminal account: it is root's way in on a
/// server without a panel, made and restored by the installer. Demoted,
/// disabled, deleted or reset here, root's socket would stop working (or,
/// reset, the account would be open to enrolment).
fn not_terminal(target: &crate::store::User) -> ApiResult<()> {
    if crate::accounts::is_terminal_account(&target.email) {
        return Err(ApiError::forbidden(
            "the terminal account is not managed here: it belongs to root's socket, and `ployrix-gateway-installer repair` restores it",
        ));
    }
    Ok(())
}

/// Changes another account. Nobody changes an account above their own
/// role; nobody demotes, disables or resets themself here.
async fn user_update(
    st: Shared,
    a: Actor,
    id: web::Path<i64>,
    body: web::Json<UserUpdate>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    a.need_recent_auth()?;
    let target = st.store.user(*id).await?.ok_or_else(ApiError::not_found)?;
    not_terminal(&target)?;
    if target.id == a.user.id {
        return Err(ApiError::bad(
            "change your own account under Account settings",
        ));
    }
    if !a.user.role.may_grant(target.role) {
        return Err(ApiError::forbidden(
            "you can only change accounts below your role",
        ));
    }
    if let Some(r) = body.role
        && !a.user.role.may_grant(r)
    {
        return Err(ApiError::forbidden(
            "you can only give roles below your own",
        ));
    }
    let change = crate::accounts::AccountChange {
        role: body.role,
        disabled: body.disabled,
        reset_mfa: body.reset_mfa,
    };
    st.store
        .change_user(&target, change, &a.name(), &a.ip)
        .await?;
    Ok(HttpResponse::Ok().json(st.store.user(target.id).await?))
}

async fn user_delete(st: Shared, a: Actor, id: web::Path<i64>) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    a.need_recent_auth()?;
    let target = st.store.user(*id).await?.ok_or_else(ApiError::not_found)?;
    not_terminal(&target)?;
    if target.id == a.user.id {
        return Err(ApiError::bad("you cannot remove your own account"));
    }
    if !a.user.role.may_grant(target.role) {
        return Err(ApiError::forbidden(
            "you can only remove accounts below your role",
        ));
    }
    st.store.delete_user(target.id).await?;
    st.store
        .audit(&a.name(), "user.deleted", &target.email, json!({}), &a.ip)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

async fn user_revoke(st: Shared, a: Actor, id: web::Path<i64>) -> ApiResult<HttpResponse> {
    a.need(Permission::Users)?;
    let target = st.store.user(*id).await?.ok_or_else(ApiError::not_found)?;
    not_terminal(&target)?;
    // No scope lets an API token end the sign-ins of its own account (see
    // `auth::revoke_others`), by this route either.
    if a.session.is_none() && target.id == a.user.id {
        return Err(ApiError::forbidden(
            "API tokens cannot end the sessions of their own account; sign in",
        ));
    }
    if !a.user.role.may_grant(target.role) {
        return Err(ApiError::forbidden(
            "you can only change accounts below your role",
        ));
    }
    let n = st.store.sessions_revoke(target.id, None).await?;
    st.store
        .audit(
            &a.name(),
            "user.sessions_revoked",
            &target.email,
            json!({"count": n}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({"revoked": n})))
}

// ---- API tokens ----

/// A session sees its own tokens (with the Users permission: everyone's).
/// An API token sees its account's tokens only with the Users scope.
async fn tokens(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    if a.session.is_none() {
        a.need(Permission::Users)?;
    }
    let all = a.permissions.contains(&Permission::Users) && a.session.is_some();
    Ok(HttpResponse::Ok().json(st.store.api_tokens_of((!all).then_some(a.user.id)).await?))
}

#[derive(Deserialize)]
struct NewToken {
    name: String,
    scopes: Vec<Permission>,
    /// Days until it expires (1–365); tokens always expire.
    days: i64,
}

async fn token_create(st: Shared, a: Actor, body: web::Json<NewToken>) -> ApiResult<HttpResponse> {
    a.need_recent_auth()?;
    if !(1..=365).contains(&body.days) {
        return Err(ApiError::bad("a token lives 1 to 365 days"));
    }
    let expires = crate::store::now() + body.days * 86_400;
    let (token, id) = st
        .store
        .api_token_create(&a.user, &body.name, &body.scopes, Some(expires))
        .await?;
    st.store
        .audit(
            &a.name(),
            "token.created",
            &body.name,
            json!({"id": id, "scopes": body.scopes}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Created().json(json!({"id": id, "token": token, "expires_at": expires})))
}

/// One's own tokens; with the Users permission also those of accounts
/// below one's role (owners: everyone's). Others look absent. An API token
/// revokes tokens, its account's included, only with the Users scope.
async fn token_revoke(st: Shared, a: Actor, id: web::Path<i64>) -> ApiResult<HttpResponse> {
    if a.session.is_none() {
        a.need(Permission::Users)?;
    }
    let owner = st
        .store
        .api_token_owner(*id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let allowed = owner.id == a.user.id
        || (a.permissions.contains(&Permission::Users) && a.user.role.may_grant(owner.role));
    if !allowed || !st.store.api_token_revoke(*id, None).await? {
        return Err(ApiError::not_found());
    }
    st.store
        .audit(
            &a.name(),
            "token.revoked",
            &id.to_string(),
            json!({}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ---- Alerts ----

/// What is wrong now and what was lately, and whether anybody is told.
async fn alerts_get(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let s = alerts::load(&st.store).await?;
    let told = s.enabled && (s.webhook.is_some() || mail::configured(&st.store).await?);
    Ok(HttpResponse::Ok().json(json!({
        "open": st.store.alerts_open().await?,
        "ended": st.store.alerts_ended(100).await?,
        "enabled": s.enabled,
        "told": told,
    })))
}

async fn alerts_settings_get(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    let s = alerts::load(&st.store).await?;
    // The server only: the rest of the URL lets its holder write there.
    let host = s
        .webhook
        .as_ref()
        .and_then(|w| w.url.as_deref())
        .and_then(|u| alerts::webhook_target(u).ok())
        .map(|(e, _)| e.host);
    Ok(HttpResponse::Ok().json(json!({
        "settings": s,
        "webhook_host": host,
        "mail_configured": mail::configured(&st.store).await?,
        "sent_to": alerts::recipients(&st.store, &s).await?,
        "kinds": alerts::Kind::ALL,
    })))
}

/// Only an owner decides who hears of problems: whoever could change it
/// could silence the alerts about their own doing.
async fn alerts_settings_put(
    st: Shared,
    a: Actor,
    body: web::Json<alerts::Settings>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    if !a.is_owner() {
        return Err(ApiError::forbidden(
            "only an owner changes who is told about problems",
        ));
    }
    a.need_recent_auth()?;
    body.check().map_err(ApiError::bad)?;
    let new_url = body.webhook.as_ref().is_some_and(|w| w.url.is_some());
    if body.webhook.is_some() && !new_url {
        let kept = alerts::load(&st.store).await?.webhook;
        if kept.and_then(|w| w.url).is_none() {
            return Err(ApiError::bad("enter the webhook's URL"));
        }
    }
    alerts::save(&st.store, &body).await?;
    st.store
        .audit(
            &a.name(),
            "settings.alerts",
            "",
            json!({
                "enabled": body.enabled,
                "recipients": body.recipients.len(),
                "muted": body.muted,
                "webhook": body.webhook.as_ref().map(|w| w.format),
                "webhook_url_changed": new_url,
            }),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({})))
}

/// Sends a test on every channel. An owner's to use, like the settings:
/// it names what the mail server or the webhook answered.
async fn alerts_test(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    if !a.is_owner() {
        return Err(ApiError::forbidden("only an owner sends test alerts"));
    }
    if !st
        .store
        .limits
        .mail_tests
        .allow(&format!("user:{}", a.user.id), crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "too many test messages in a minute; wait and try again",
        ));
    }
    let r = alerts::test(&st).await.map_err(|e| ApiError::new(500, e))?;
    if r["mail"].is_null() && r["webhook"].is_null() {
        return Err(ApiError::new(
            409,
            "nobody is told yet: set up email or a webhook first",
        ));
    }
    st.store
        .audit_best_effort(
            &a.name(),
            "settings.alerts_tested",
            "",
            json!({
                "mail": r["mail"]["error"].is_null() && !r["mail"].is_null(),
                "webhook": r["webhook"]["error"].is_null() && !r["webhook"].is_null(),
            }),
            &a.ip,
        )
        .await;
    Ok(HttpResponse::Ok().json(r))
}

// ---- Email ----

async fn email_get(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    let s = mail::load(&st.store).await?;
    let has_password = s.as_ref().is_some_and(|s| s.password.is_some());
    Ok(HttpResponse::Ok().json(json!({"settings": s, "password_set": has_password})))
}

async fn email_put(
    st: Shared,
    a: Actor,
    body: web::Json<mail::Settings>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    // Where password-reset links and security notices of every account go,
    // owners included: an administrator who could change it could take an
    // owner's reset link, which the role rules otherwise keep from them.
    if !a.is_owner() {
        return Err(ApiError::forbidden(
            "only an owner changes the mail settings (password-reset links are sent through them)",
        ));
    }
    a.need_recent_auth()?;
    if let Some(old) = mail::load(&st.store).await?
        && body.needs_password_again(&old)
    {
        return Err(ApiError::bad(
            "enter the SMTP password again: the server, port, user name or TLS mode changed, and the stored password is only sent where it was set for",
        ));
    }
    mail::save(&st.store, &body).await?;
    st.store
        .audit(
            &a.name(),
            "settings.email",
            &body.host,
            json!({"password_changed": body.password.is_some()}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({})))
}

/// Sends a test message to the signed-in account: a few per account and
/// minute (each makes the panel connect to the mail server). The server's
/// own words go to owners, who chose the server; anyone else learns only
/// that it failed (the reason is in the admin log), so the test cannot be
/// used to read what a host on the panel's network answers.
async fn email_test(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    if !st
        .store
        .limits
        .mail_tests
        .allow(&format!("user:{}", a.user.id), crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "too many test messages in a minute; wait and try again",
        ));
    }
    let sent = mail::send(
        &st.store,
        &a.user.email,
        "Test message",
        "Email from the Ployrix Gateway admin panel works.",
    )
    .await;
    st.store
        .audit_best_effort(
            &a.name(),
            if sent.is_ok() {
                "settings.email_tested"
            } else {
                "settings.email_test_failed"
            },
            &a.user.email,
            json!({}),
            &a.ip,
        )
        .await;
    sent.map_err(|e| {
        if a.is_owner() {
            ApiError::new(502, format!("sending failed: {e}"))
        } else {
            tracing::warn!(error = %e, "test message not sent");
            ApiError::new(
                502,
                "sending failed (an owner sees the reason here; it is also in the admin log)",
            )
        }
    })?;
    Ok(HttpResponse::Ok().json(json!({"sent_to": a.user.email})))
}

// ---- Country and network databases ----

/// `GET /settings/geoip`: whether automatic updates are on, and from where.
async fn geoip_get(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    Ok(HttpResponse::Ok().json(json!({
        "enabled": crate::geoip::enabled(&st.store).await,
        "available": st.geoip.available(),
        "source": crate::geoip::SOURCE,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoipSetting {
    enabled: bool,
}

/// `PUT /settings/geoip`: turns automatic updates on or off. Turning them
/// on makes the schedule look right away.
async fn geoip_put(st: Shared, a: Actor, body: web::Json<GeoipSetting>) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    if body.enabled && !st.geoip.available() {
        return Err(ApiError::bad(
            crate::geoip::Failure::Unavailable.to_string(),
        ));
    }
    crate::geoip::set_enabled(&st.store, body.enabled).await?;
    st.store
        .audit(
            &a.name(),
            "geoip.auto_update",
            if body.enabled { "on" } else { "off" },
            json!({"source": crate::geoip::SOURCE}),
            &a.ip,
        )
        .await?;
    if body.enabled {
        st.geoip.wake();
    }
    Ok(HttpResponse::Ok().json(json!({"enabled": body.enabled})))
}

/// `GET /geoip/status`: installed month, path, last check and error, next
/// check, and the attribution to show.
async fn geoip_status(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let mut status = crate::geoip::status(&st).await;
    // Where the panel keeps its databases; what the configuration names is
    // in the configuration.
    if a.need(Permission::Settings).is_err() {
        status["path"] = serde_json::Value::Null;
        status["asn_path"] = serde_json::Value::Null;
        if let Some(e) = status["last_error"].as_str() {
            status["last_error"] = super::hide_paths(e).into();
        }
    }
    Ok(HttpResponse::Ok().json(status))
}

/// `POST /geoip/update-now`: checks for a newer database right away. One
/// per five minutes for the whole panel (each may download tens of MiB).
async fn geoip_update_now(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    if !st.geoip.available() {
        return Err(ApiError::bad(
            crate::geoip::Failure::Unavailable.to_string(),
        ));
    }
    if !st
        .store
        .limits
        .geoip_updates
        .allow("update-now", crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "the database was checked a moment ago; wait five minutes and try again",
        ));
    }
    st.store
        .audit(&a.name(), "geoip.update_requested", "", json!({}), &a.ip)
        .await?;
    match crate::geoip::run(&st, &a.name(), &a.ip, false).await {
        Ok(o) => Ok(HttpResponse::Ok().json(&o)),
        Err(crate::geoip::Failure::Busy) => Err(ApiError::new(409, "an update is already running")),
        Err(crate::geoip::Failure::Unavailable) => Err(ApiError::bad(
            crate::geoip::Failure::Unavailable.to_string(),
        )),
        Err(crate::geoip::Failure::Failed(m)) => Err(ApiError::new(
            502,
            format!(
                "the update failed: {}",
                m.chars().take(300).collect::<String>()
            ),
        )),
    }
}

// ---- Audit ----

#[derive(Deserialize)]
struct AuditQuery {
    before: Option<i64>,
    limit: Option<i64>,
}

/// What a row of the audit log tells others than owners: what failed, but
/// not where on this server.
fn hide_audit_places(action: &str, detail: &mut serde_json::Value) {
    super::hide_error_paths(detail);
    if action == "nodes.add"
        && let Some(address) = detail.get_mut("address")
    {
        *address = "on this server".into();
    }
    if let Some(serde_json::Value::String(why)) = detail.get_mut("reason") {
        // A refused change begins with its place in the document.
        let place = why.find(": ").filter(|_| action.starts_with("config."));
        let (place, said) = why.split_at(place.unwrap_or(0));
        *why = format!("{place}{}", super::hide_paths(said));
    }
}

async fn audit(st: Shared, a: Actor, q: web::Query<AuditQuery>) -> ApiResult<HttpResponse> {
    a.need(Permission::Audit)?;
    let rows =
        sqlx::query("SELECT * FROM audit WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?")
            .bind(q.before)
            .bind(q.before)
            .bind(q.limit.unwrap_or(100).clamp(1, 500))
            .fetch_all(&st.store.pool)
            .await
            .map_err(crate::store::StoreError::from)?;
    let list = rows
        .iter()
        .map(|r| -> Result<_, sqlx::Error> {
            let detail = r.try_get::<String, _>("detail")?;
            let mut detail = serde_json::from_str(&detail).unwrap_or_default();
            if !a.is_owner() {
                hide_audit_places(&r.try_get::<String, _>("action")?, &mut detail);
            }
            Ok(json!({
                "id": r.try_get::<i64, _>("id")?,
                "at": r.try_get::<i64, _>("at")?,
                "actor": r.try_get::<String, _>("actor")?,
                "action": r.try_get::<String, _>("action")?,
                "target": r.try_get::<String, _>("target")?,
                "detail": detail,
                "ip": r.try_get::<String, _>("ip")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(crate::store::StoreError::from)?;
    Ok(HttpResponse::Ok().json(list))
}

// ---- Backups ----

async fn backups(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    let (interval_hours, keep) = st.store.backup_policy().await?;
    Ok(HttpResponse::Ok().json(json!({
        "backups": st.store.backups()?,
        "interval_hours": interval_hours,
        "keep": keep,
    })))
}

async fn backup_create(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    // Each copies and seals the whole database: a few per account and hour.
    if !st
        .store
        .limits
        .backups
        .allow(&format!("user:{}", a.user.id), crate::store::now())
    {
        return Err(ApiError::new(
            429,
            "too many backups made in an hour; the newest ones are in the list",
        ));
    }
    let (_, keep) = st.store.backup_policy().await?;
    let b = st.store.backup_create(keep).await?;
    st.store
        .audit(&a.name(), "backup.created", &b.name, json!({}), &a.ip)
        .await?;
    Ok(HttpResponse::Created().json(b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    interval_hours: u64,
    keep: usize,
}

async fn backup_policy(st: Shared, a: Actor, body: web::Json<Policy>) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    a.need_recent_auth()?;
    if body.interval_hours > 24 * 30 || !(1..=365).contains(&body.keep) {
        return Err(ApiError::bad(
            "interval: 0 (off) to 720 hours; keep: 1 to 365 backups",
        ));
    }
    st.store
        .set_setting("backup_interval_hours", &body.interval_hours.to_string())
        .await?;
    st.store
        .set_setting("backup_keep", &body.keep.to_string())
        .await?;
    st.store
        .audit(
            &a.name(),
            "backup.policy",
            "",
            json!({"interval_hours": body.interval_hours, "keep": body.keep}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({})))
}

/// The sealed file; useless without the server's key.
async fn backup_download(st: Shared, a: Actor, name: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    a.need_recent_auth()?;
    let bytes = st
        .store
        .backup_read(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    st.store
        .audit(&a.name(), "backup.downloaded", &name, json!({}), &a.ip)
        .await?;
    Ok(HttpResponse::Ok()
        .content_type("application/octet-stream")
        .insert_header((
            "Content-Disposition",
            format!("attachment; filename=\"{name}\""),
        ))
        .body(bytes))
}

async fn backup_delete(st: Shared, a: Actor, name: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    a.need_recent_auth()?;
    if !st.store.backup_delete(&name)? {
        return Err(ApiError::not_found());
    }
    st.store
        .audit(&a.name(), "backup.deleted", &name, json!({}), &a.ip)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

async fn backup_verify(st: Shared, a: Actor, name: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::Backups)?;
    // One at a time: each opens a whole database on disk.
    static VERIFYING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _one = VERIFYING
        .try_acquire()
        .map_err(|_| ApiError::new(429, "Another backup is being verified; try again shortly."))?;
    match st.store.backup_verify(&name).await {
        Ok(Some(s)) => Ok(HttpResponse::Ok().json(json!({"valid": true, "summary": s}))),
        Ok(None) => Err(ApiError::not_found()),
        Err(e) => {
            // Why, in the admin log; the answer names no path of this
            // machine.
            tracing::warn!(backup = %*name, error = %e, "backup verification failed");
            let shown = e.to_string();
            let shown = if shown.contains('/') {
                "the backup could not be read or opened on the server (see the admin log)".into()
            } else {
                shown
            };
            Ok(HttpResponse::Ok().json(json!({"valid": false, "error": shown})))
        }
    }
}

// ---- The panel ----

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// Serves the embedded panel; unknown API paths are 404 JSON.
pub async fn panel(req: HttpRequest, st: Shared) -> HttpResponse {
    let path = req.path();
    if path.starts_with("/api/") {
        return HttpResponse::NotFound().json(json!({"error": "not found"}));
    }
    let Some(assets) = st.assets else {
        return HttpResponse::NotFound()
            .content_type("text/plain; charset=utf-8")
            .body("No web panel here; manage this server with `ployrix-gateway manage` or the API under /api/v1.");
    };
    let want = path.trim_start_matches('/');
    let want = if want.is_empty() { "index.html" } else { want };
    let found = assets
        .iter()
        .find(|(p, _)| *p == want)
        .or_else(|| assets.iter().find(|(p, _)| *p == "index.html"));
    match found {
        Some((p, body)) => {
            let cache = if p.starts_with("assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            HttpResponse::Ok()
                .content_type(content_type(p))
                .insert_header(("cache-control", cache))
                .body(*body)
        }
        None => HttpResponse::NotFound().finish(),
    }
}

#[cfg(test)]
mod container_view_tests {
    use super::*;

    #[test]
    fn the_view_passes_on_only_the_inventory_and_the_state() {
        let report = json!({
            "endpoint": "tcp://10.0.0.9:2375", "mode": "containers", "connected": true,
            "last_sync_unix": 5, "last_error": null,
            "containers": [{"container": "web", "id": "abc", "state": "routed"}],
            "discovered": [{"name": "web", "id": "abc", "networks": {}, "ports": [80], "opted_in": true}]
        });
        let v = container_view(&report);
        assert_eq!(v["enabled"], true);
        assert_eq!(v["containers"][0]["name"], "web");
        assert!(
            v.get("endpoint").is_none(),
            "the Docker endpoint stays on the server"
        );
        assert_eq!(container_view(&Value::Null)["enabled"], false);
    }
}

#[cfg(test)]
mod plan_change_tests {
    use super::*;

    /// A plan that removes, adds or shifts an entry holding a secret
    /// file's path shows the whole entry in `changes`: the path is hidden
    /// there for everyone but owners, as it is in the document.
    #[test]
    fn the_changes_of_a_plan_hide_secret_file_paths_from_non_owners() {
        let before = json!({
            "ai_gateway": {"providers": [
                {"id": "gone", "api_key_file": "/etc/keys/gone.key"},
                {"id": "kept", "api_key_file": "/etc/keys/kept.key", "model": "a"}
            ]},
            "sources": {"consul": {"api_token_file": "/etc/keys/consul"}},
            "plain": [{"password_file": "/etc/keys/first"}]
        });
        let after = json!({
            "ai_gateway": {"providers": [
                {"id": "kept", "api_key_file": "/etc/keys/moved.key", "model": "b"},
                {"id": "new", "api_key_file": "/etc/keys/new.key"}
            ]},
            "plain": [{"password_file": "/etc/keys/zero", "x": 1}, {"password_file": "/etc/keys/first"}]
        });
        let shown = serde_json::to_string(&plan_changes(false, &before, &after)).expect("json");
        assert!(!shown.contains("/etc/keys"), "{shown}");
        assert!(shown.contains(guard::HIDDEN), "{shown}");
        // What changed is still listed.
        for path in [
            "/ai_gateway/providers[id=kept]/model",
            "/sources",
            "/plain/1",
        ] {
            assert!(shown.contains(path), "{path}: {shown}");
        }
        // An owner reads the paths.
        let owner = serde_json::to_string(&plan_changes(true, &before, &after)).expect("json");
        assert!(owner.contains("/etc/keys/moved.key"), "{owner}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_is_visited_at_the_port_of_the_listeners_it_is_on() {
        // The site's listeners as protocol and address. Another site is on
        // the usual port.
        let visited = |listeners: &str, https: bool, contained: bool| {
            let mut all: Vec<Value> = (listeners.split(' ').enumerate())
                .map(|(i, l)| {
                    let (protocol, address) = l.split_once('@').unwrap();
                    json!({"name": format!("l{i}"), "protocol": protocol, "address": address})
                })
                .collect();
            let on: Vec<Value> = all.iter().map(|l| l["name"].clone()).collect();
            all.push(json!({"name": "other", "protocol": "http", "address": "0.0.0.0:80"}));
            let doc = json!({"listeners": all, "routes": [
                {"hosts": ["a.example"], "listeners": on},
                {"hosts": ["b.example"], "listeners": ["other"]}]});
            let (url, inside) = visited_at(&doc, "a.example", https, contained);
            (url, inside.join(" "))
        };
        for (listeners, https, url, inside) in [
            (
                "http@0.0.0.0:80 https@[::]:443",
                true,
                "https://a.example/",
                "",
            ),
            (
                "http@0.0.0.0:80 https@[::]:443",
                false,
                "http://a.example/",
                "",
            ),
            ("http@0.0.0.0:8080", false, "http://a.example:8080/", ""),
            (
                "http@0.0.0.0:80 https@10.0.0.5:8443",
                true,
                "https://a.example:8443/",
                "",
            ),
            // One on the usual port is enough, where others reach it.
            (
                "http@0.0.0.0:8080 http@10.0.0.5:80",
                false,
                "http://a.example/",
                "",
            ),
            (
                "http@127.0.0.1:80 http@10.0.0.5:8080",
                false,
                "http://a.example:8080/",
                "",
            ),
            // Behind another server on this machine, whose port is not known.
            ("http@127.0.0.1:8080", false, "http://a.example/", "l0"),
            (
                "https@127.0.0.1:443 https@[::1]:8443",
                true,
                "https://a.example/",
                "l0 l1",
            ),
            ("http@0.0.0.0:0", false, "http://a.example/", ""),
            ("http@unix:/run/web.sock", false, "http://a.example/", ""),
        ] {
            let found = visited(listeners, https, false);
            assert_eq!(found, (url.to_owned(), inside.to_owned()), "{listeners}");
        }
        // A container's port 8443 is mostly 443 of the machine.
        let (url, _) = visited("https@0.0.0.0:8443", true, true);
        assert_eq!(url, "https://a.example/");
    }
}
