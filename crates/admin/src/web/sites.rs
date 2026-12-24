//! Static sites uploaded in the panel (`admin::sites`, `--sites-dir`).
//!
//! Reading (Read permission): sites, their releases and which releases
//! the running configuration serves. Changing (Config write): creating a
//! site, uploading a release (an archive streamed to disk, never held in
//! memory, at most [`sites::MAX_ARCHIVE`]), deleting a release or a site
//! the running configuration does not serve. Serving a release is a
//! configuration change like any other (a `static` route's `root`), made
//! and rolled back through the usual versioned apply. Every change is
//! audited.

use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::rbac::Permission;
use crate::sites::{self, SiteError, Sites};
use crate::versions;
use actix_web::{HttpResponse, web};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/sites")
            .route("", web::get().to(list))
            .route("", web::post().to(create))
            .route("/{site}", web::delete().to(delete_site))
            .route("/{site}/releases", web::post().to(upload))
            .route("/{site}/releases/{id}", web::delete().to(delete_release)),
    );
}

fn folder(st: &Shared) -> ApiResult<Arc<Sites>> {
    st.panel.sites.clone().ok_or_else(|| {
        ApiError::new(
            404,
            "Static site uploads are off: start the panel with --sites-dir <folder>.",
        )
    })
}

fn site_error(e: SiteError) -> ApiError {
    match e {
        SiteError::Bad(m) => ApiError::bad(m),
        SiteError::Missing(m) => ApiError::new(404, m),
        SiteError::Conflict(m) => ApiError::new(409, m),
        SiteError::Full(m) => ApiError::new(507, m),
        SiteError::Io(m) => {
            tracing::error!(error = %m, "static sites");
            ApiError::new(500, format!("The sites folder could not be changed: {m}"))
        }
    }
}

/// The document roots the running configuration serves (empty when none
/// is applied yet), for a caller that holds the apply lock. An error when
/// that cannot be found out: nothing is deleted on a guess.
async fn served(st: &Shared) -> ApiResult<Vec<PathBuf>> {
    let running = versions::adopt_running_locked(&st.store, &st.gateway).await;
    let Some(id) = running.map_err(super::api::apply_error)? else {
        return Ok(Vec::new());
    };
    let text = st.store.version_document(id).await?;
    let doc = text.and_then(|t| serde_json::from_str(&t).ok());
    let doc = doc.ok_or_else(|| ApiError::new(409, "The current configuration cannot be read."))?;
    Ok(sites::served_roots(&doc))
}

/// `GET /sites`: whether uploads are on, the folder, and every site with
/// its releases (`served`: a route of the running configuration uses it).
async fn list(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Read)?;
    let Some(s) = st.panel.sites.clone() else {
        return Ok(HttpResponse::Ok().json(json!({"enabled": false, "sites": []})));
    };
    let roots = {
        let _lock = st.store.lock_apply().await;
        served(&st).await.unwrap_or_default()
    };
    let list = tokio::task::spawn_blocking(move || s.list())
        .await
        .map_err(|e| ApiError::new(500, e.to_string()))?
        .map_err(site_error)?;
    let sites: Vec<_> = list
        .into_iter()
        .map(|site| {
            let releases: Vec<_> = site
                .releases
                .iter()
                .map(|r| {
                    let mut v = serde_json::to_value(r).unwrap_or_default();
                    v["served"] = json!(roots.iter().any(|p| p == Path::new(&r.root)));
                    v
                })
                .collect();
            json!({"name": site.name, "releases": releases})
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({
        "enabled": true,
        "limits": {
            "archive_bytes": sites::MAX_ARCHIVE,
            "unpacked_bytes": sites::MAX_UNPACKED,
            "entries": sites::MAX_ENTRIES,
            "releases": sites::MAX_RELEASES,
        },
        "sites": sites,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
}

/// `POST /sites` `{name}`: an empty site.
async fn create(st: Shared, a: Actor, body: web::Json<Create>) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let s = folder(&st)?;
    s.create(&body.name).await.map_err(site_error)?;
    st.store
        .audit_best_effort(&a.name(), "site.created", &body.name, json!({}), &a.ip)
        .await;
    Ok(HttpResponse::Created().json(json!({"name": body.name})))
}

/// Removes the upload's temporary file however the request ends.
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `POST /sites/{site}/releases`: the request body is the archive
/// (`.tar.gz`, `.tar` or `.zip`, recognised by its contents). Answers the
/// new release with the root to give a `static` route.
async fn upload(
    st: Shared,
    a: Actor,
    path: web::Path<String>,
    mut payload: web::Payload,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let s = folder(&st)?;
    let site = path.into_inner();
    sites::check_name(&site).map_err(site_error)?;
    let _slot = s.upload_slot().ok_or_else(|| {
        ApiError::new(429, "Another upload is being unpacked; try again shortly.")
    })?;
    // Beside the sites (same file system), in a folder no site name can
    // take; readable by the panel only. File work runs off the request
    // workers (there are two, shared with every other request).
    let tmp_dir = s.dir().join(".uploads");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::new(500, e.to_string()))?;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| ApiError::new(500, e.to_string()))?;
    let tmp = TempFile(tmp_dir.join(hex::encode(rnd)));
    let receive = async {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp.0)
            .await
            .map_err(|e| ApiError::new(500, e.to_string()))?;
        let room = sites::room(s.dir());
        let mut total: u64 = 0;
        while let Some(chunk) = payload.next().await {
            let chunk = chunk.map_err(|e| ApiError::bad(format!("upload: {e}")))?;
            total += chunk.len() as u64;
            if total > room {
                return Err(site_error(sites::full()));
            }
            if total > sites::MAX_ARCHIVE {
                return Err(ApiError::new(
                    413,
                    format!(
                        "The archive is larger than {} MiB.",
                        sites::MAX_ARCHIVE >> 20
                    ),
                ));
            }
            f.write_all(&chunk)
                .await
                .map_err(|e| ApiError::new(500, e.to_string()))?;
        }
        if total == 0 {
            return Err(ApiError::bad("Send the archive as the request body."));
        }
        f.sync_all()
            .await
            .map_err(|e| ApiError::new(500, e.to_string()))?;
        Ok(())
    };
    // A sender that stalls gives its slot back: there are two.
    match tokio::time::timeout(s.upload_time(), receive).await {
        Ok(r) => r?,
        Err(_) => {
            return Err(ApiError::new(
                408,
                format!(
                    "The archive did not arrive within {} seconds.",
                    s.upload_time().as_secs()
                ),
            ));
        }
    }
    let result = s.upload(&site, &tmp.0, &a.name()).await;
    match result {
        Ok(r) => {
            st.store
                .audit_best_effort(
                    &a.name(),
                    "site.release_uploaded",
                    &format!("{site}/{}", r.id),
                    json!({"files": r.files, "bytes": r.bytes, "sha256": r.sha256, "skipped": r.skipped}),
                    &a.ip,
                )
                .await;
            Ok(HttpResponse::Created().json(r))
        }
        Err(e) => {
            st.store
                .audit_best_effort(
                    &a.name(),
                    "site.release_refused",
                    &site,
                    json!({"reason": e.to_string()}),
                    &a.ip,
                )
                .await;
            Err(site_error(e))
        }
    }
}

/// `DELETE /sites/{site}/releases/{id}`: refused while the running
/// configuration serves it.
async fn delete_release(
    st: Shared,
    a: Actor,
    path: web::Path<(String, String)>,
) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let s = folder(&st)?;
    let (site, id) = path.into_inner();
    {
        // No configuration that serves it is applied meanwhile.
        let _lock = st.store.lock_apply().await;
        let roots = served(&st).await?;
        s.delete_release(&site, &id, |p| roots.iter().any(|r| r == p))
            .await
            .map_err(site_error)?;
    }
    // Nodes that hold a copy drop it too, unless they still serve it.
    let nodes = crate::nodes::prune_content(&st.store, &[(site.clone(), id.clone())]).await;
    st.store
        .audit_best_effort(
            &a.name(),
            "site.release_deleted",
            &format!("{site}/{id}"),
            json!({"nodes": nodes}),
            &a.ip,
        )
        .await;
    Ok(HttpResponse::NoContent().finish())
}

/// `DELETE /sites/{site}`: refused while the running configuration serves
/// any of its releases.
async fn delete_site(st: Shared, a: Actor, path: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need(Permission::ConfigWrite)?;
    let s = folder(&st)?;
    let site = path.into_inner();
    let lock = st.store.lock_apply().await;
    let roots = served(&st).await?;
    let ids: Vec<(String, String)> = s
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter(|x| x.name == site)
        .flat_map(|x| x.releases)
        .map(|r| (site.clone(), r.id))
        .collect();
    s.delete_site(&site, |p| roots.iter().any(|r| r.starts_with(p)))
        .await
        .map_err(site_error)?;
    drop(lock);
    let nodes = crate::nodes::prune_content(&st.store, &ids).await;
    st.store
        .audit_best_effort(
            &a.name(),
            "site.deleted",
            &site,
            json!({"nodes": nodes}),
            &a.ip,
        )
        .await;
    Ok(HttpResponse::NoContent().finish())
}
