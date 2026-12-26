//! Diagnostics stay on the authenticated admin listener. The client never
//! supplies a patch, a URL, a filesystem path or a private-network override.
use super::api::{apply_error, guarded};
use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::{rbac::Permission, versions};
use actix_web::{HttpResponse, web};
use ployrix_gateway_config::GatewayConfig;
use ployrix_gateway_doctor::{self as doctor, Inputs, host, net, probe};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/doctor")
            .route("/run", web::post().to(run))
            .route("/preview", web::post().to(preview))
            .route("/apply", web::post().to(apply)),
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    domain: Option<String>,
}

fn stale() -> ApiError {
    ApiError::new(409, "The gateway changed. Run Doctor and preview again.")
}

async fn run(st: Shared, a: Actor, body: web::Json<Scan>) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _slot = SLOTS
        .try_acquire()
        .map_err(|_| ApiError::new(429, "Doctor is busy. Try again shortly."))?;
    let version = versions::adopt_running(&st.store, &st.gateway)
        .await
        .map_err(apply_error)?
        .ok_or_else(|| ApiError::new(409, "Apply a gateway configuration first."))?;
    let (live, bytes) = crate::doctor::fetch_live(&st.gateway).await;
    let bytes =
        bytes.ok_or_else(|| ApiError::new(502, "Cannot read the running configuration."))?;
    let cfg = GatewayConfig::from_json(&bytes).map_err(|_| stale())?;
    let mut domains = doctor::own_names(&cfg);
    domains.retain(|d| !d.contains('*') && d.len() <= 253);
    if let Some(name) = &body.domain
        && !domains.contains(name)
    {
        return Err(ApiError::bad("Choose a domain served by this gateway."));
    }
    let mut folders = vec![("panel state".into(), st.store.dir().to_owned())];
    folders.extend(crate::doctor::access_log_dir(Path::new("/")));
    let inputs = Inputs {
        live: Some(live),
        live_document: Some(bytes),
        domains: body.domain.iter().cloned().collect(),
        host: Some(host::HostFacts::collect(&folders)),
        ..Inputs::default()
    };
    let admin_api = st.gateway.addr().to_string();
    let mut report = doctor::run(
        inputs,
        probe::Client::new(Default::default(), Default::default(), &[]),
        net::SystemResolver::default(),
        false,
    )
    .await;
    if !a.is_owner() {
        for source in &mut report.sources {
            *source = without_places(source, &admin_api);
        }
    }
    for f in &mut report.findings {
        // Host topology is not part of the versioned document.
        if f.id == "CFG-006" {
            f.auto_fix = false;
        }
        f.changes.clear();
        // Where the panel keeps its data and the gateway its files and its
        // admin API is not for every account that can read.
        if !a.is_owner() {
            for text in [
                &mut f.title,
                &mut f.evidence,
                &mut f.expected,
                &mut f.explanation,
                &mut f.fix,
                &mut f.risk,
            ] {
                *text = without_places(text, &admin_api);
            }
            // The panel names a finding it can mend by this.
            if !f.auto_fix {
                f.subject = without_places(&f.subject, &admin_api);
            }
        }
    }
    Ok(HttpResponse::Ok().json(json!({"version":version,"domains":domains,"report":report})))
}

/// `text` without files of this machine and where the gateway's admin API is.
fn without_places(text: &str, admin_api: &str) -> String {
    super::hide_paths(&text.replace(admin_api, "(its address)")).into_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    base: i64,
    id: String,
    subject: String,
    digest: Option<String>,
    #[serde(default)]
    confirm: bool,
}

async fn preview(st: Shared, a: Actor, body: web::Json<Selection>) -> ApiResult<HttpResponse> {
    change(st, a, body.into_inner(), false).await
}
async fn apply(st: Shared, a: Actor, body: web::Json<Selection>) -> ApiResult<HttpResponse> {
    change(st, a, body.into_inner(), true).await
}

async fn change(st: Shared, a: Actor, s: Selection, commit: bool) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    if commit && !s.confirm {
        return Err(ApiError::bad("Confirm the preview before applying."));
    }
    let _lock = st.store.lock_apply().await;
    if st.store.current_version().await? != Some(s.base) {
        return Err(stale());
    }
    let text = st.store.version_document(s.base).await?.ok_or_else(stale)?;
    // A dry run must not even adopt a new version. Check the actual running
    // document, including edits by writers that reused an admin revision.
    let generation = versions::generation(&st.gateway)
        .await
        .map_err(apply_error)?;
    let running = st.gateway.get("/config").await.map_err(|_| stale())?;
    if !running.status.is_success()
        || versions::normalized(&running.body).ok_or_else(stale)?
            != versions::normalized(text.as_bytes()).ok_or_else(stale)?
    {
        return Err(stale());
    }
    let doc: Value = serde_json::from_str(&text).map_err(|_| stale())?;
    let (plan, candidate) =
        doctor::remediation::prepare(&doc, &s.id, &s.subject).map_err(|e| ApiError::new(422, e))?;
    let candidate = std::sync::Arc::new(candidate);
    guarded(&st, &a, &candidate).await?;
    let digest = preview_digest(&s, generation, &plan)?;
    if !commit {
        return Ok(HttpResponse::Ok().json(json!({"plan":plan,"digest":digest})));
    }
    if s.digest.as_ref() != Some(&digest) {
        return Err(stale());
    }
    let document = serde_json::to_string_pretty(&*candidate)
        .map_err(|_| ApiError::new(500, "Cannot encode configuration."))?;
    let note = format!("Doctor {} from version {}", s.id, s.base);
    let version = versions::apply_at_locked(
        &st.store,
        &st.gateway,
        &document,
        Some(s.base),
        &a.name(),
        &note,
        generation,
    )
    .await
    .map_err(apply_error)?;
    Ok(HttpResponse::Ok().json(json!({"version":version})))
}

fn preview_digest(s: &Selection, generation: u64, plan: &doctor::fix::Plan) -> ApiResult<String> {
    let proof = serde_json::to_vec(&(s.base, generation, &s.id, &s.subject, plan))
        .map_err(|_| ApiError::new(500, "Cannot encode Doctor preview."))?;
    Ok(hex::encode(ring::digest::digest(
        &ring::digest::SHA256,
        &proof,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_left_out() {
        for (text, left) in [
            ("admin API 127.0.0.1:8081", "admin API (its address)"),
            ("upstream u", "upstream u"),
        ] {
            assert_eq!(without_places(text, "127.0.0.1:8081"), left);
        }
        let disk = "panel state (/var/lib/ployrix/admin): 3 % free";
        assert!(!without_places(disk, "unix:/run/x/admin.sock").contains("/var"));
        let api = "admin API unix:/run/x/admin.sock";
        assert!(!without_places(api, "unix:/run/x/admin.sock").contains("/run"));
    }

    #[test]
    fn preview_is_bound_to_subject_version_generation_and_exact_diff() {
        let mut s: Selection =
            serde_json::from_value(json!({"base":1,"id":"CFG-008","subject":"upstream u"}))
                .expect("selection");
        let mut plan = doctor::fix::Plan {
            valid: true,
            errors: vec![],
            edits: vec![doctor::fix::Edit {
                finding: "CFG-008",
                pointer: "/upstreams/0/timeouts/response_body_idle_ms".into(),
                before: Some(json!(0)),
                after: json!(60000),
            }],
        };
        let hash =
            |s: &Selection, g, p: &doctor::fix::Plan| preview_digest(s, g, p).expect("digest");
        let original = hash(&s, 2, &plan);
        s.confirm = true;
        s.digest = Some(original.clone());
        assert_eq!(original, hash(&s, 2, &plan));
        assert_ne!(original, hash(&s, 3, &plan));
        s.base = 2;
        assert_ne!(original, hash(&s, 2, &plan));
        s.base = 1;
        s.subject.push('2');
        assert_ne!(original, hash(&s, 2, &plan));
        s.subject.pop();
        plan.edits[0].after = json!(5000);
        assert_ne!(original, hash(&s, 2, &plan));
        assert!(
            serde_json::from_value::<Selection>(
                json!({"base":1,"id":"CFG-008","subject":"upstream u","patch":[]})
            )
            .is_err()
        );
    }
}

#[cfg(test)]
#[actix_web::test]
async fn doctor_routes_enforce_scopes_before_gateway_access() {
    use crate::{gateway::GatewayApi, rbac::Role, store::Store};
    use actix_web::{App, test};
    use std::sync::Arc;
    let dir = std::env::temp_dir().join(format!(
        "doctor-auth-{}",
        ployrix_security::random_token().expect("rng")
    ));
    let store = Store::open(&dir).await.expect("store");
    let user = store
        .create_enrolled_user(
            "reader@example.com",
            "long fixture pass phrase 938",
            Role::Viewer,
            b"doctor-test-totp-secret",
            &[],
        )
        .await
        .expect("reader");
    let (token, _) = store
        .api_token_create(&user, "diagnostics", &[Permission::Read], None)
        .await
        .expect("token");
    let url = "https://panel.example.com";
    let state = web::Data::new(Arc::new(super::State {
        store,
        gateway: GatewayApi::new(
            crate::gateway::Endpoint::Unix(dir.join("unused.sock")),
            dir.join("unused.token"),
        )
        .expect("client"),
        panel: super::Panel {
            public_url: url.into(),
            allow: vec![],
            trusted_proxies: vec![],
            proxy_socket: None,
            browse_roots: vec![],
            sites: None,
            root_socket: None,
            tcp: true,
            own_ports: vec![],
            web: true,
        },
        assets: None,
        passkeys: crate::passkey::Passkeys::new(url),
        breach: crate::breached::Breach::off(),
        host: None,
        previews: Default::default(),
        geoip: crate::geoip::Updater::off(),
        resolver: Default::default(),
        watching: Default::default(),
    }));
    let app = test::init_service(App::new().app_data(state).configure(routes)).await;
    for path in ["run", "preview", "apply"] {
        let payload = if path == "run" {
            json!({})
        } else {
            json!({"base":1,"id":"CFG-008","subject":"upstream u","confirm":true})
        };
        let req = || {
            test::TestRequest::post()
                .uri(&format!("/api/v1/doctor/{path}"))
                .set_json(&payload)
        };
        assert_eq!(
            test::call_service(&app, req().to_request())
                .await
                .status()
                .as_u16(),
            401
        );
        if path != "run" {
            let r = req()
                .insert_header(("authorization", format!("Bearer {token}")))
                .to_request();
            assert_eq!(test::call_service(&app, r).await.status().as_u16(), 403);
        }
    }
    drop(app);
    std::fs::remove_dir_all(dir).expect("cleanup");
}
