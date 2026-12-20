//! The host: installed version, updates, route sources and restarting the
//! gateway. The panel checks and downloads signed releases itself; what
//! needs root it leaves as a request for the installer's host service
//! ([`crate::host`]). Only owners act, after confirming their password.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use actix_web::{HttpResponse, web};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::auth::Actor;
use super::{ApiError, ApiResult, Shared};
use crate::host::{self, Envelope, Installation, Request, Sources, Status};
use crate::rbac::Permission;
use crate::release::{self, Source, Version};

/// A `Running` status older than this is taken as abandoned (the host
/// service's own timeout is 20 minutes).
const STALE_SECS: u64 = 30 * 60;

/// Where host requests go and what root reports (`--host-dir`,
/// `--host-status`, `--installation`).
#[derive(Debug)]
pub struct HostOps {
    pub dir: PathBuf,
    pub status: PathBuf,
    pub installation: PathBuf,
    /// The panel's own part of an update (checking, downloading).
    local: Mutex<Option<Local>>,
}

#[derive(Debug, Clone, Serialize)]
struct Local {
    state: &'static str,
    version: String,
    message: String,
    at: u64,
}

impl HostOps {
    /// Creates the host directory (the panel's, mode 0700) if needed.
    pub fn new(dir: PathBuf, status: PathBuf, installation: PathBuf) -> Result<Self, String> {
        for (what, p) in [
            ("--host-dir", &dir),
            ("--host-status", &status),
            ("--installation", &installation),
        ] {
            if !p.is_absolute() {
                return Err(format!("{what}: an absolute path"));
            }
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        Ok(Self {
            dir,
            status,
            installation,
            local: Mutex::new(None),
        })
    }

    fn installation(&self) -> Result<Installation, ApiError> {
        let b = std::fs::read(&self.installation).map_err(|e| {
            ApiError::new(
                409,
                format!("the installation record cannot be read: {}", e.kind()),
            )
        })?;
        serde_json::from_slice(&b)
            .map_err(|e| ApiError::new(500, format!("the installation record: {e}")))
    }

    fn status(&self) -> Option<Status> {
        let b = std::fs::read(&self.status).ok()?;
        serde_json::from_slice(&b).ok()
    }

    fn pending(&self) -> bool {
        self.dir.join(host::REQUEST_FILE).exists()
    }

    fn busy(&self) -> bool {
        if self.pending() {
            return true;
        }
        if matches!(
            self.local.lock().map(|l| l.as_ref().map(|l| l.state)),
            Ok(Some("downloading"))
        ) {
            return true;
        }
        matches!(self.status(), Some(Status::Running { started_at, .. }) if now().saturating_sub(started_at) < STALE_SECS)
    }

    /// Takes the host for a download unless something is in progress: the
    /// check and the claim are one step under the lock, so of two requests
    /// sent together one is refused.
    fn claim(&self, l: Local) -> bool {
        let Ok(mut g) = self.local.lock() else {
            return false;
        };
        if self.pending()
            || matches!(g.as_ref().map(|l| l.state), Some("downloading"))
            || matches!(self.status(), Some(Status::Running { started_at, .. }) if now().saturating_sub(started_at) < STALE_SECS)
        {
            return false;
        }
        *g = Some(l);
        true
    }

    fn set_local(&self, l: Option<Local>) {
        if let Ok(mut g) = self.local.lock() {
            *g = l;
        }
    }

    /// Leaves a request for root (written aside, then renamed in place, so
    /// root never reads half of one).
    fn submit(&self, by: &str, request: Request) -> Result<Envelope, ApiError> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| ApiError::new(500, "no randomness"))?;
        let env = Envelope {
            id: hex::encode(id),
            requested_by: by.chars().take(320).collect(),
            requested_at: now(),
            request,
        };
        env.check().map_err(ApiError::bad)?;
        let text = serde_json::to_vec(&env).map_err(|e| ApiError::new(500, e.to_string()))?;
        let tmp = self.dir.join(".request.json.tmp");
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, &text).map_err(|e| ApiError::new(500, e))?;
        std::fs::rename(&tmp, self.dir.join(host::REQUEST_FILE))
            .map_err(|e| ApiError::new(500, format!("the request: {e}")))?;
        Ok(env)
    }
}

fn write_new(p: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.sync_all()
        })
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/system")
            .route("", web::get().to(overview))
            .route("/update/check", web::post().to(check))
            .route("/update/apply", web::post().to(apply))
            .route("/sources", web::put().to(sources))
            .route("/restart-gateway", web::post().to(restart_gateway)),
    );
}

fn ops(st: &Shared) -> ApiResult<&HostOps> {
    st.host.as_deref().ok_or_else(|| {
        ApiError::new(
            409,
            "this panel was not installed with ployrix-gateway-installer: updates and host settings are done by hand",
        )
    })
}

fn owner(a: &Actor) -> ApiResult<()> {
    if !a.is_owner() {
        return Err(ApiError::forbidden("only owners manage the host"));
    }
    Ok(())
}

fn source(inst: &Installation) -> ApiResult<Source> {
    let u = inst.answers.update.as_ref().ok_or_else(|| {
        ApiError::new(
            409,
            "no update source is configured (release URL and signing key); set it with the installer",
        )
    })?;
    Source::new(&u.url, &u.public_key).map_err(|e| ApiError::new(409, e))
}

async fn overview(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need(Permission::Settings)?;
    let panel_version = env!("CARGO_PKG_VERSION");
    let Some(h) = st.host.as_deref() else {
        return Ok(HttpResponse::Ok().json(json!({
            "managed": false,
            "panel_version": panel_version,
        })));
    };
    let inst = h.installation()?;
    let local = h.local.lock().ok().and_then(|l| l.clone());
    Ok(HttpResponse::Ok().json(json!({
        "managed": true,
        "panel_version": panel_version,
        "installed_version": inst.version(),
        "update_source": inst.answers.update.as_ref().map(|u| json!({"url": u.url})),
        "sources": inst.answers.sources,
        "status": h.status(),
        "pending": h.pending(),
        "local": local,
        "can_manage": a.is_owner(),
    })))
}

#[derive(Serialize)]
struct Available {
    installed: String,
    latest: String,
    newer: bool,
    released: Option<String>,
    notes: Option<String>,
}

/// The installed version as one releases can be compared with, or the
/// refusal: without it "newer" cannot be told from "older", and the panel
/// installs nothing.
fn comparable(installed: &str) -> ApiResult<Version> {
    Version::parse(installed).map_err(|_| {
        ApiError::new(
            409,
            format!(
                "the installed version {installed:?} cannot be compared with releases, so the panel does not update it; update on the server's command line"
            ),
        )
    })
}

async fn check(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    owner(&a)?;
    let h = ops(&st)?;
    let inst = h.installation()?;
    let src = source(&inst)?;
    let checked = src
        .check()
        .await
        .map_err(|e| ApiError::new(502, format!("checking {}: {e}", src.url())))?;
    let installed = inst.version().to_owned();
    let newer = checked.manifest.version() > comparable(&installed)?;
    // This machine's files must be in it before anyone is told to install.
    if newer {
        checked
            .manifest
            .needed(release::arch())
            .map_err(|e| ApiError::new(502, e))?;
    }
    st.store
        .audit(
            &a.name(),
            "system.update.checked",
            &checked.manifest.version,
            json!({"installed": installed, "newer": newer}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(Available {
        installed,
        latest: checked.manifest.version.clone(),
        newer,
        released: checked.manifest.released.clone(),
        notes: checked.manifest.notes.clone(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyBody {
    version: String,
}

async fn apply(st: Shared, a: Actor, body: web::Json<ApplyBody>) -> ApiResult<HttpResponse> {
    owner(&a)?;
    a.need_recent_auth()?;
    let h = ops(&st)?;
    let wanted = Version::parse(&body.version).map_err(ApiError::bad)?;
    let inst = h.installation()?;
    let src = source(&inst)?;
    let installed = inst.version().to_owned();
    // Only ever forward, and only from a version that can be compared: an
    // installed version this panel cannot read is no licence to install
    // any release (an older one among them).
    if wanted <= comparable(&installed)? {
        return Err(ApiError::bad(format!(
            "{} is not newer than the installed {installed}",
            body.version
        )));
    }
    if !h.claim(Local {
        state: "downloading",
        version: body.version.clone(),
        message: format!("downloading {} from {}", body.version, src.url()),
        at: now(),
    }) {
        return Err(ApiError::new(409, "another host operation is in progress"));
    }
    if let Err(e) = st
        .store
        .audit(
            &a.name(),
            "system.update.requested",
            &body.version,
            json!({"installed": installed}),
            &a.ip,
        )
        .await
    {
        h.set_local(None);
        return Err(e.into());
    }
    let st2 = st.clone();
    let by = a.name();
    let ip = a.ip.clone();
    let version = body.version.clone();
    actix_web::rt::spawn(async move {
        let Some(h) = st2.host.as_deref() else {
            return;
        };
        let r = stage(h, &src, &version).await;
        let r = match r {
            Ok(()) => h
                .submit(
                    &by,
                    Request::Upgrade {
                        version: version.clone(),
                    },
                )
                .map(drop)
                .map_err(|e| e.message),
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => h.set_local(None),
            Err(e) => {
                tracing::warn!(error = %e, version = %version, "update download failed");
                let _ = st2
                    .store
                    .audit(
                        &by,
                        "system.update.failed",
                        &version,
                        json!({"error": e}),
                        &ip,
                    )
                    .await;
                h.set_local(Some(Local {
                    state: "failed",
                    version,
                    message: e,
                    at: now(),
                }));
            }
        }
    });
    Ok(HttpResponse::Accepted().json(json!({"version": body.version})))
}

/// Fetches and checks the release, then downloads this machine's files
/// into a fresh staging directory.
async fn stage(h: &HostOps, src: &Source, version: &str) -> Result<(), String> {
    let checked = src.check().await?;
    if checked.manifest.version != version {
        return Err(format!(
            "the release source now offers {}, not {version}; check again",
            checked.manifest.version
        ));
    }
    let dir = h.dir.join(host::STAGING_DIR);
    if std::fs::symlink_metadata(&dir).is_ok() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let r = src.download(&checked, &dir).await;
    if r.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    r
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesBody {
    sources: Sources,
}

async fn sources(st: Shared, a: Actor, body: web::Json<SourcesBody>) -> ApiResult<HttpResponse> {
    owner(&a)?;
    a.need_recent_auth()?;
    let h = ops(&st)?;
    body.sources.check().map_err(ApiError::bad)?;
    if h.busy() {
        return Err(ApiError::new(409, "another host operation is in progress"));
    }
    let env = h.submit(
        &a.name(),
        Request::Sources {
            sources: body.sources.clone(),
        },
    )?;
    st.store
        .audit(
            &a.name(),
            "system.sources.requested",
            &env.id,
            json!({"sources": body.sources}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Accepted().json(json!({"id": env.id})))
}

async fn restart_gateway(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    owner(&a)?;
    a.need_recent_auth()?;
    let h = ops(&st)?;
    if h.busy() {
        return Err(ApiError::new(409, "another host operation is in progress"));
    }
    let env = h.submit(&a.name(), Request::RestartGateway)?;
    st.store
        .audit(
            &a.name(),
            "system.gateway.restart_requested",
            &env.id,
            json!({}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Accepted().json(json!({"id": env.id})))
}

/// For tests: a host directory set up for the panel.
pub fn ops_for_tests(dir: &Path) -> Arc<HostOps> {
    Arc::new(
        HostOps::new(
            dir.join("host"),
            dir.join("status.json"),
            dir.join("install.json"),
        )
        .expect("host ops"),
    )
}
