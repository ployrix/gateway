//! Configuration versions: every document applied through the panel is
//! kept with its author; applying is validate → record → push → mark, with
//! optimistic locking so two editors cannot overwrite each other, and a
//! rollback is applying an earlier version again.

use crate::gateway::GatewayApi;
use crate::store::{Result, Store, StoreError, now};
use ployrix_gateway_config::GatewayConfig;
use sqlx::Row;

/// Versions kept (the oldest beyond are removed; the applied one never).
pub const KEEP: i64 = 200;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Version {
    pub id: i64,
    pub author: String,
    pub note: String,
    pub created_at: i64,
    pub applied: bool,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// Someone applied another version since the caller read `base`.
    #[error(
        "the configuration changed since you opened it (now version {current}); reload and apply again"
    )]
    Conflict { current: i64 },
    /// The gateway takes its configuration from elsewhere (Docker labels
    /// over `--config`, for example) and refuses every apply.
    #[error("the gateway does not take configuration from the panel: {0}")]
    Managed(String),
    #[error("the configuration is not valid: {0}")]
    Invalid(String),
    #[error("the gateway refused the configuration: {0}")]
    Refused(String),
    #[error("{0}")]
    Gateway(String),
    /// The web application firewall refused the configuration rendered
    /// from the document (or it cannot be rendered); nothing was applied.
    #[error("{0}")]
    Waf(String),
    /// The WAF runs but its admin API does not answer: it would keep its
    /// old configuration, so nothing was applied.
    #[error("{0}")]
    WafStale(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl Store {
    /// The id of the version the gateway runs (last applied), if any.
    pub async fn current_version(&self) -> Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT MAX(id) FROM config_versions WHERE applied = 1")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn versions(&self, limit: i64) -> Result<Vec<Version>> {
        let rows = sqlx::query("SELECT id, author, note, created_at, applied, error FROM config_versions ORDER BY id DESC LIMIT ?")
            .bind(limit.clamp(1, KEEP))
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(Version {
                    id: r.try_get("id")?,
                    author: r.try_get("author")?,
                    note: r.try_get("note")?,
                    created_at: r.try_get("created_at")?,
                    applied: r.try_get::<i64, _>("applied")? != 0,
                    error: r.try_get("error")?,
                })
            })
            .collect()
    }

    /// Every `cert_path` and `key_path` named by a version that was applied
    /// (the ones a rollback may apply again).
    pub async fn applied_certificate_paths(&self) -> Result<Vec<String>> {
        let docs: Vec<String> =
            sqlx::query_scalar("SELECT document FROM config_versions WHERE applied = 1")
                .fetch_all(&self.pool)
                .await?;
        let mut out = std::collections::BTreeSet::new();
        for d in docs {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&d) else {
                continue;
            };
            let served = v["certificates"].as_array().into_iter().flatten();
            // The ones shown to applications.
            let shown = v["upstreams"].as_array().into_iter().flatten();
            for c in served.chain(shown.map(|u| &u["tls"]["client_certificate"])) {
                for k in ["cert_path", "key_path"] {
                    if let Some(p) = c[k].as_str() {
                        out.insert(p.to_owned());
                    }
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    pub async fn version_document(&self, id: i64) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT document FROM config_versions WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }
}

/// Validates `document`, records it, pushes it to the gateway and marks it
/// applied. `base`: the version the editor started from (`None` only when
/// no version exists yet); a different current version is a conflict.
/// Takes the panel-wide apply lock; a caller that already read the current
/// version under [`Store::lock_apply`] uses [`apply_locked`].
pub async fn apply(
    store: &Store,
    gw: &GatewayApi,
    document: &str,
    base: Option<i64>,
    author: &str,
    note: &str,
) -> std::result::Result<i64, ApplyError> {
    let _one_at_a_time = store.lock_apply().await;
    apply_locked(store, gw, document, base, author, note).await
}

/// [`apply`] for a caller that holds [`Store::lock_apply`] (the guard is
/// the proof; it must stay alive until this returns).
pub async fn apply_locked(
    store: &Store,
    gw: &GatewayApi,
    document: &str,
    base: Option<i64>,
    author: &str,
    note: &str,
) -> std::result::Result<i64, ApplyError> {
    apply_inner(store, gw, document, base, author, note, None).await
}

/// As [`apply_locked`], pinned to a gateway generation read before
/// previewing a change or observing a health window. The gateway checks
/// it again at activation, including when a WAF sync was needed.
pub async fn apply_at_locked(
    store: &Store,
    gw: &GatewayApi,
    document: &str,
    base: Option<i64>,
    author: &str,
    note: &str,
    generation: u64,
) -> std::result::Result<i64, ApplyError> {
    apply_inner(store, gw, document, base, author, note, Some(generation)).await
}

/// [`GatewayConfig::from_json`], which takes seconds for the largest
/// documents: not on a worker that answers everybody else's requests.
pub async fn read(
    document: &str,
) -> std::result::Result<GatewayConfig, ployrix_gateway_config::ParseError> {
    use serde::de::Error as _;
    let custom = serde_json::Error::custom::<tokio::task::JoinError>;
    let document = document.to_owned();
    let read = move || GatewayConfig::from_json(document.as_bytes());
    let read = tokio::task::spawn_blocking(read).await;
    read.unwrap_or_else(|e| Err(ployrix_gateway_config::ParseError::Json(custom(e))))
}

async fn apply_inner(
    store: &Store,
    gw: &GatewayApi,
    document: &str,
    base: Option<i64>,
    author: &str,
    note: &str,
    pinned: Option<u64>,
) -> std::result::Result<i64, ApplyError> {
    let mut cfg = (read(document).await).map_err(|e| ApplyError::Invalid(e.to_string()))?;
    let current = store.current_version().await?;
    let stale = match pinned {
        Some(g) if current == base => generation(gw).await? != g,
        _ => false,
    };
    if current != base || stale {
        store
            .audit_best_effort(
                author,
                "config.apply_conflict",
                &format!("base {}", base.unwrap_or(0)),
                serde_json::json!({"note": note, "current": current}),
                "",
            )
            .await;
        return Err(ApplyError::Conflict {
            current: current.unwrap_or(0),
        });
    }
    // The document of the current version again: no new version in the
    // history, but it is still sent to the WAF and the gateway, so applying
    // it again brings a WAF or gateway that drifted back in line.
    let unchanged = match current {
        Some(cur) => store
            .version_document(cur)
            .await?
            .is_some_and(|t| same_document(&t, document))
            .then_some(cur),
        None => None,
    };
    let id: i64 = match unchanged {
        Some(cur) => cur,
        None => sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at) VALUES (?, ?, ?, ?) RETURNING id")
            .bind(document)
            .bind(author)
            .bind(note.chars().take(500).collect::<String>())
            .bind(now())
            .fetch_one(&store.pool)
            .await
            .map_err(StoreError::from)?,
    };

    // The gateway records the revision with the configuration, and applies
    // it only if it still runs the generation read now (under the lock
    // above): a writer that bypasses the panel cannot be overwritten.
    cfg.revision = Some(format!("admin-{id}"));
    let body = serde_json::to_vec(&cfg).map_err(|e| ApplyError::Invalid(e.to_string()))?;
    // A gateway whose content folder is the sites folder takes only stamped
    // releases: one uploaded before manifests gets its manifest now.
    if let Some(sites) = store.sites()
        && let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&body)
    {
        sites.make_manifests(sites.needed_releases(&doc)).await;
    }
    // The WAF learns the new routes before the gateway sends them (ADR
    // G0009); a WAF that refuses its configuration stops the apply.
    let waf = gw.waf().filter(|w| w.managed()).cloned();
    let prepared = match &waf {
        Some(w) => w.before_push(&cfg, gw).await,
        None => Ok(()),
    };
    let outcome = match prepared {
        Err(e @ crate::waf::LoadError::Stale(_)) => Err(ApplyError::WafStale(e.to_string())),
        Err(e) => Err(ApplyError::Waf(e.to_string())),
        Ok(()) => match &push(gw, body, pinned, id).await {
            // A 409 is either a newer generation (someone applied) or a
            // gateway that refuses every apply; the generation tells which.
            Ok((a, expected)) if a.status == http::StatusCode::CONFLICT => {
                match generation(gw).await {
                    Ok(g) if g == *expected => {
                        Err(ApplyError::Managed(refusal(&a.json(), || a.text())))
                    }
                    _ => Err(ApplyError::Conflict {
                        current: current.unwrap_or(0),
                    }),
                }
            }
            Ok((a, _)) if a.status.is_success() => Ok(()),
            Ok((a, _)) => {
                let why = refusal(&a.json(), || a.text());
                let doc = serde_json::from_str(document).unwrap_or_default();
                let why = crate::guard::without_secret_paths(why, &doc);
                Err(ApplyError::Refused(why))
            }
            Err(e) => Err(ApplyError::Gateway(e.clone())),
        },
    };
    if let Some(w) = &waf {
        w.after_push(outcome.is_ok().then_some(&cfg), gw).await;
    }
    let error = outcome.as_ref().err().map(ToString::to_string);
    // A failed resend leaves the current version as it was: it is still
    // the one recorded as running.
    if unchanged.is_none() || outcome.is_ok() {
        sqlx::query("UPDATE config_versions SET applied = ?, error = ? WHERE id = ?")
            .bind(i64::from(outcome.is_ok()))
            .bind(&error)
            .bind(id)
            .execute(&store.pool)
            .await
            .map_err(StoreError::from)?;
    }
    // Further nodes take the version once the primary gateway runs it and
    // it is recorded, one at a time, under the same lock (ADR G0010); a
    // crash midway leaves drift, which the reconcile repairs.
    let nodes = if outcome.is_ok() {
        let want =
            crate::nodes::Want::of(&cfg, id).map_err(|e| ApplyError::Invalid(e.to_string()))?;
        crate::nodes::roll(store, &want).await
    } else {
        Vec::new()
    };
    // Keep the history bounded; the running version stays.
    sqlx::query("DELETE FROM config_versions WHERE id <= (SELECT MAX(id) FROM config_versions) - ? AND id != COALESCE((SELECT MAX(id) FROM config_versions WHERE applied = 1), 0)")
        .bind(KEEP)
        .execute(&store.pool)
        .await
        .map_err(StoreError::from)?;
    store
        .audit_best_effort(
            author,
            if outcome.is_ok() {
                "config.apply"
            } else {
                "config.apply_failed"
            },
            &format!("version {id}"),
            serde_json::json!({
                "note": note,
                "error": error,
                // The current version sent again; no version was recorded.
                "unchanged": unchanged.is_some(),
                // What the WAF runs after this apply (`not_managed` without one).
                "waf_sync": waf.as_ref().map(|w| w.status()).unwrap_or_default(),
                "nodes": nodes,
            }),
            "",
        )
        .await;
    outcome.map(|()| id)
}

/// What a dry run could not check, and what it noticed.
#[derive(Debug, Default)]
pub struct DryRun {
    /// Checks only the real apply makes, because they need its effect:
    /// `gateway_activation` (the gateway compiles the routes, checks the
    /// releases its content folder serves and the generation, and refuses
    /// when another controller owns it) and, with a managed WAF,
    /// `waf_load` (whether the WAF accepts its configuration) and, when
    /// the WAF's admin API does not answer and the document names another
    /// WAF endpoint than the running one, `waf_health` (a dry run probes
    /// only the running document's health listener).
    pub not_checked: Vec<&'static str>,
    /// What the real apply only warns about: a served release that cannot
    /// get its content manifest.
    pub warnings: Vec<String>,
}

/// The checks of [`apply_inner`] after validation and the base, in
/// check-only form and in the same order, for a dry run of `document`:
/// the content manifests of the served releases (listed, not written) and
/// the WAF ([`crate::waf::WafControl::check`]: rendered, its admin API
/// asked, nothing loaded). Nothing is recorded or sent.
pub async fn dry_run(
    store: &Store,
    gw: &GatewayApi,
    document: &str,
) -> std::result::Result<DryRun, ApplyError> {
    let cfg = (read(document).await).map_err(|e| ApplyError::Invalid(e.to_string()))?;
    let mut out = DryRun {
        not_checked: vec!["gateway_activation"],
        warnings: Vec::new(),
    };
    if let Some(sites) = store.sites()
        && let Ok(doc) = serde_json::to_value(&cfg)
    {
        for (site, id) in sites.needed_releases(&doc) {
            match sites.check_manifest(&site, &id).await {
                Ok(()) => {}
                // An upload is being unpacked; everybody who changes the
                // configuration waits for this.
                Err(crate::sites::SiteError::Conflict(_)) => {
                    out.not_checked.push("content_manifests");
                    break;
                }
                Err(e) => out.warnings.push(format!(
                    "release {site}/{id} cannot get a content manifest: {e}"
                )),
            }
        }
    }
    if let Some(w) = gw.waf().filter(|w| w.managed()) {
        match w.check(&cfg, gw).await {
            Ok(true) => {}
            Ok(false) => out.not_checked.push("waf_health"),
            Err(e @ crate::waf::LoadError::Stale(_)) => {
                return Err(ApplyError::WafStale(e.to_string()));
            }
            Err(e) => return Err(ApplyError::Waf(e.to_string())),
        }
        out.not_checked.push("waf_load");
    }
    Ok(out)
}

/// Refuse to write without an authoritative generation.
pub async fn generation(gw: &GatewayApi) -> std::result::Result<u64, ApplyError> {
    #[derive(serde::Deserialize)]
    struct Status {
        generation: u64,
    }
    let status = gw.get("/status").await.map_err(ApplyError::Gateway)?;
    status
        .read::<Status>()
        .filter(|_| status.status.is_success())
        .map(|s| s.generation)
        .ok_or_else(|| ApplyError::Gateway("could not read the gateway generation".into()))
}

/// `PUT /config` conditional on the generation the gateway runs now.
/// The version id goes along as the monotonic sequence and the body's
/// SHA-256 as its digest: the gateway refuses an older sequence and a body
/// that does not match.
async fn push(
    gw: &GatewayApi,
    body: Vec<u8>,
    pinned: Option<u64>,
    id: i64,
) -> std::result::Result<(crate::gateway::Answer, u64), String> {
    let expected = match pinned {
        Some(g) => g,
        None => generation(gw).await.map_err(|e| e.to_string())?,
    };
    let headers = [
        ("x-expected-generation", expected.to_string()),
        ("x-config-sequence", id.to_string()),
        ("x-config-digest", crate::nodes::digest(&body)),
    ];
    let a = gw
        .call_with(http::Method::PUT, "/config", Some(body), &headers)
        .await?;
    Ok((a, expected))
}

/// A current version stored by a release that did not refuse values written
/// by position (`guard::check_shape`): its number and where. The rules for
/// non-owners did not see such a value, so an owner should look at it.
pub async fn stored_by_position(
    store: &Store,
) -> crate::store::Result<Option<(i64, String, String)>> {
    let Some(id) = store.current_version().await? else {
        return Ok(None);
    };
    let author: String = sqlx::query_scalar("SELECT author FROM config_versions WHERE id = ?")
        .bind(id)
        .fetch_one(&store.pool)
        .await?;
    let doc = store.version_document(id).await?;
    Ok(doc
        .and_then(|d| serde_json::from_str(&d).ok())
        .and_then(|d| crate::guard::check_shape(&d).err())
        .map(|m| (id, author, m)))
}

/// The gateway's running document, recorded as a version when the history
/// is empty (first start of the panel beside a running gateway) or when it
/// differs from the last applied version (changed outside the panel).
/// Takes the apply lock (an apply in flight is not mistaken for an outside
/// change); a caller that holds it uses [`adopt_running_locked`].
pub async fn adopt_running(
    store: &Store,
    gw: &GatewayApi,
) -> std::result::Result<Option<i64>, ApplyError> {
    let _one_at_a_time = store.lock_apply().await;
    adopt_running_locked(store, gw).await
}

/// How often [`adopt_running_locked`] reads the gateway again when its
/// configuration changed while it was read.
const ADOPT_TRIES: usize = 3;

/// [`adopt_running`] for a caller that holds [`Store::lock_apply`].
///
/// The document and the gateway's status (whether it leaves parts out)
/// come from two calls; they are taken as one answer only when the
/// gateway's generation is the same before and after both, and read again
/// otherwise.
pub async fn adopt_running_locked(
    store: &Store,
    gw: &GatewayApi,
) -> std::result::Result<Option<i64>, ApplyError> {
    for _ in 0..ADOPT_TRIES {
        let before = generation(gw).await?;
        let a = gw.get("/config").await.map_err(ApplyError::Gateway)?;
        let (after, left_out) = status_of(gw).await?;
        if before == after {
            return adopt_answer(store, a, left_out).await;
        }
    }
    Err(ApplyError::Gateway(
        "the gateway's configuration kept changing while it was read; try again".into(),
    ))
}

/// The generation and `left_out_total` of one `GET /status`.
async fn status_of(gw: &GatewayApi) -> std::result::Result<(u64, u64), ApplyError> {
    let status = gw.get("/status").await.map_err(ApplyError::Gateway)?;
    let v = status.json();
    let generation = v["generation"]
        .as_u64()
        .filter(|_| status.status.is_success())
        .ok_or_else(|| ApplyError::Gateway("could not read the gateway generation".into()))?;
    Ok((generation, v["left_out_total"].as_u64().unwrap_or(0)))
}

/// [`adopt_running_locked`] on the gateway's `GET /config` answer `a` and
/// its `left_out_total` at the same generation.
async fn adopt_answer(
    store: &Store,
    a: crate::gateway::Answer,
    left_out: u64,
) -> std::result::Result<Option<i64>, ApplyError> {
    if !a.status.is_success() {
        return Err(ApplyError::Gateway(format!("GET /config: {}", a.status)));
    }
    let running = a.json();
    if running.is_null() {
        return Ok(None);
    }
    let revision = running
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut doc = running.clone();
    if let Some(o) = doc.as_object_mut() {
        o.remove("revision");
    }
    let text =
        serde_json::to_string_pretty(&doc).map_err(|e| ApplyError::Invalid(e.to_string()))?;
    if let Some(cur) = store.current_version().await? {
        // The gateway runs what we applied last: its revision names it.
        if revision.as_deref() == Some(format!("admin-{cur}").as_str()) {
            return Ok(Some(cur));
        }
        // Otherwise compare documents with defaults filled in the same way
        // (the gateway answers with every field, a stored one may omit them).
        let last = store.version_document(cur).await?.unwrap_or_default();
        if normalized(last.as_bytes()).is_some_and(|v| v == doc) {
            return Ok(Some(cur));
        }
    }
    // A gateway that serves its stored document without the parts this
    // build lacks answers with that reduced document. Recorded as a
    // version it would replace the whole one as the running version, and
    // the parts would be gone for a build that has them too.
    if left_out > 0 {
        return Ok(store.current_version().await?);
    }
    let id: i64 = sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'gateway', 'adopted from the running gateway', ?, 1) RETURNING id")
        .bind(&text)
        .bind(now())
        .fetch_one(&store.pool)
        .await
        .map_err(StoreError::from)?;
    store
        .audit_best_effort(
            "system",
            "config.adopt",
            &format!("version {id}"),
            serde_json::json!({}),
            "",
        )
        .await;
    Ok(Some(id))
}

/// The ids of the routes [`without_unbuilt`] turned into routes that
/// answer 503, as `removed` and the resulting `doc` name them.
pub fn answering_unavailable(
    removed: &[ployrix_gateway_config::modules::ModuleUse],
    doc: &serde_json::Value,
) -> Vec<String> {
    removed
        .iter()
        .filter_map(|u| {
            u.path
                .strip_prefix("routes[")
                .and_then(|r| r.strip_suffix("].action"))
                .and_then(|i| i.parse::<usize>().ok())
        })
        .filter_map(|i| doc["routes"][i]["id"].as_str().map(str::to_owned))
        .collect()
}

/// `doc` without the parts that need a module this build lacks (the
/// `ai_gateway` section and the module's switch go; a route with the `ai`
/// action stays and answers 503, keeping its matchers and access rules)
/// and without listener `trusted_proxies` that trust nearly every peer
/// (with the listener's `proxy_protocol`), and what was removed. The document is changed as it is written: only
/// those routes are rewritten, nothing else is touched or filled in; the
/// typed document decides what changes ([`GatewayConfig::remove_unbuilt`])
/// and the result is checked against it.
pub fn without_unbuilt(
    doc: &serde_json::Value,
) -> std::result::Result<
    (
        serde_json::Value,
        Vec<ployrix_gateway_config::modules::ModuleUse>,
    ),
    String,
> {
    let read = |v: &serde_json::Value| {
        serde_json::from_value::<GatewayConfig>(v.clone()).map_err(|e| e.to_string())
    };
    let mut typed = read(doc)?;
    let removed = typed.remove_unbuilt();
    let mut out = doc.clone();
    let mut routes: Vec<usize> = Vec::new();
    for u in &removed {
        if let Some(i) = u
            .path
            .strip_prefix("routes[")
            .and_then(|r| r.strip_suffix("].action"))
            .and_then(|i| i.parse().ok())
        {
            routes.push(i);
        } else if let Some(module) = u
            .path
            .strip_prefix("modules.")
            .and_then(|m| m.strip_suffix(".enabled"))
        {
            if let Some(m) = out.get_mut("modules").and_then(|m| m.as_object_mut()) {
                m.remove(module);
            }
            if out["modules"].as_object().is_some_and(|m| m.is_empty())
                && let Some(o) = out.as_object_mut()
            {
                o.remove("modules");
            }
        } else if let Some((i, field)) = u
            .path
            .strip_prefix("listeners[")
            .and_then(|r| r.split_once("]."))
        {
            // `trusted_proxies` that trust nearly every peer, and the
            // `proxy_protocol` that needs them: both default to off.
            if let Some(l) = i
                .parse::<usize>()
                .ok()
                .and_then(|i| out.get_mut("listeners")?.get_mut(i)?.as_object_mut())
            {
                l.remove(field);
            }
        } else if let Some(o) = out.as_object_mut() {
            o.remove(&u.path);
        }
    }
    if let Some(list) = out.get_mut("routes").and_then(|r| r.as_array_mut()) {
        for i in routes {
            if let (Some(slot), Some(r)) = (list.get_mut(i), typed.routes.get(i)) {
                *slot = serde_json::to_value(r).map_err(|e| e.to_string())?;
            }
        }
    }
    if read(&out)? != typed {
        return Err("the parts could not be removed from the document as written".into());
    }
    Ok((out, removed))
}

/// Whether two document texts hold the same JSON (formatting and key
/// order aside).
pub(crate) fn same_document(a: &str, b: &str) -> bool {
    match (
        serde_json::from_str::<serde_json::Value>(a),
        serde_json::from_str::<serde_json::Value>(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// A document as the gateway would echo it: parsed, defaults filled in,
/// without the revision.
///
/// Read as a stored document: a version written by a build with a module
/// this one lacks compares as the gateway serves it, without those parts.
pub(crate) fn normalized(text: &[u8]) -> Option<serde_json::Value> {
    let (cfg, _) = ployrix_gateway_config::GatewayConfig::from_stored_json(text).ok()?;
    let mut v = serde_json::to_value(&cfg).ok()?;
    if let Some(o) = v.as_object_mut() {
        o.remove("revision");
    }
    Some(v)
}

/// The gateway's reason for refusing a document: its `errors` (path and
/// message, at most five) when it lists them, else its `error`, else the
/// body.
fn refusal(body: &serde_json::Value, text: impl FnOnce() -> String) -> String {
    let details: Vec<String> = body["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let msg = e["message"].as_str()?;
            Some(match e["path"].as_str().filter(|p| !p.is_empty()) {
                Some(p) => format!("{p}: {msg}"),
                None => msg.to_owned(),
            })
        })
        .collect();
    match (details.len(), body["error"].as_str()) {
        (0, Some(e)) => e.to_owned(),
        (0, None) => text(),
        (n, _) if n > 5 => format!("{} (and {} more)", details[..5].join("; "), n - 5),
        _ => details.join("; "),
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::refusal;
    use serde_json::json;

    #[test]
    fn the_gateways_reasons_reach_the_operator() {
        let body = json!({"error": "configuration rejected; the previous configuration stays live",
                          "errors": [{"path": "routes[0].middlewares.compress",
                                      "message": "this gateway was built without compression"}]});
        assert_eq!(
            refusal(&body, String::new),
            "routes[0].middlewares.compress: this gateway was built without compression"
        );
        let many = json!({"errors": (0..7).map(|i| json!({"path": "", "message": format!("e{i}")})).collect::<Vec<_>>()});
        assert_eq!(
            refusal(&many, String::new),
            "e0; e1; e2; e3; e4 (and 2 more)"
        );
        assert_eq!(refusal(&json!({"error": "stale"}), String::new), "stale");
        assert_eq!(refusal(&json!(null), || "raw".into()), "raw");
    }
}

#[cfg(test)]
mod without_unbuilt_tests {
    use super::without_unbuilt;
    use serde_json::json;

    #[test]
    fn trusted_proxies_that_trust_every_peer_are_removed_as_written() {
        let doc = json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "127.0.0.1:8080", "protocol": "http",
                 "trusted_proxies": ["0.0.0.0/1", "128.0.0.0/1"], "proxy_protocol": true},
                {"name": "lan", "address": "127.0.0.1:8081", "protocol": "http",
                 "trusted_proxies": ["10.0.0.0/8"]}
            ]
        });
        let (out, removed) = without_unbuilt(&doc).expect("removes");
        let paths: Vec<&str> = removed.iter().map(|u| u.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "listeners[0].trusted_proxies",
                "listeners[0].proxy_protocol"
            ]
        );
        // The dry run must not promise the refusal of a stored document:
        // once removed, address rules see the peer's own address.
        assert!(
            removed[0].what.contains("once removed"),
            "{}",
            removed[0].what
        );
        assert!(
            !removed[0].what.contains("refuse every request"),
            "{}",
            removed[0].what
        );
        assert_eq!(
            out["listeners"][0],
            json!({"name": "web", "address": "127.0.0.1:8080", "protocol": "http"})
        );
        assert_eq!(out["listeners"][1], doc["listeners"][1]);
        ployrix_gateway_config::GatewayConfig::from_json(out.to_string().as_bytes())
            .expect("a new write accepts the result");
    }
}
