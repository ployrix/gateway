//! One opt-in window after a versioned panel apply. Measurements come
//! from the existing gateway counters, never from a browser or a probe.
use super::{Actor, ApiError, ApiResult, Shared, api};
use crate::versions;
use ployrix_gateway_config::ModuleId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{sync::Arc, time::Duration};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    window_seconds: u16,
    min_requests: u32,
    error_percent: u8,
}

#[derive(Default, Debug, Serialize)]
struct Counts {
    requests: u64,
    server_errors: u64,
    no_target: u64,
}

impl Counts {
    // Match only the gateway's own OpenMetrics series. The final label is
    // a fixed enum. A no-target can itself produce a 503, so never add them.
    fn parse(body: &str, generation: u64) -> Option<Self> {
        let mut counts = Self::default();
        let mut seen = None;
        for line in body.lines() {
            if let Some(value) = line.strip_prefix("gateway_config_generation ") {
                seen = Some(value.parse::<u64>().ok()?);
            } else if line.starts_with("gateway_requests_total{") {
                let (labels, n) = line.rsplit_once(' ')?;
                let n = n.parse::<u64>().ok()?;
                counts.requests = counts.requests.checked_add(n)?;
                if labels.ends_with(r#",code="5xx"}"#) {
                    counts.server_errors = counts.server_errors.checked_add(n)?;
                }
            } else if line.starts_with("gateway_upstream_errors_total{") {
                let (labels, n) = line.rsplit_once(' ')?;
                if labels.ends_with(r#",kind="no_healthy_target"}"#) {
                    counts.no_target = counts.no_target.checked_add(n.parse().ok()?)?;
                }
            }
        }
        (seen == Some(generation) && body.trim_end().ends_with("# EOF")).then_some(counts)
    }

    async fn read(st: &Shared, generation: u64) -> Option<Self> {
        let reply = st.gateway.get("/metrics").await.ok()?;
        if !reply.status.is_success() {
            return None;
        }
        Self::parse(std::str::from_utf8(&reply.body).ok()?, generation)
    }

    fn since(&self, before: &Self) -> Option<Self> {
        Some(Self {
            requests: self.requests.checked_sub(before.requests)?,
            server_errors: self.server_errors.checked_sub(before.server_errors)?,
            no_target: self.no_target.checked_sub(before.no_target)?,
        })
    }

    fn unhealthy(&self, policy: Policy) -> bool {
        self.requests >= u64::from(policy.min_requests)
            && u128::from(self.server_errors.max(self.no_target)) * 100
                >= u128::from(policy.error_percent) * u128::from(self.requests)
    }
}

pub(super) async fn apply(
    st: &Shared,
    a: &Actor,
    text: &str,
    base: Option<i64>,
    note: &str,
    policy: Policy,
) -> ApiResult<i64> {
    if !(1..=600).contains(&policy.window_seconds)
        || !(1..=100).contains(&policy.error_percent)
        || policy.min_requests == 0
    {
        return Err(ApiError::bad(
            "health_rollback needs 1–600 seconds, 1–100 percent and a positive sample size",
        ));
    }
    let previous = base.ok_or_else(|| ApiError::bad("health rollback needs a previous version"))?;
    let cfg = (crate::versions::read(text).await).map_err(|e| ApiError::new(422, e.to_string()))?;
    if !cfg.module_enabled(ModuleId::Observability) {
        return Err(ApiError::bad("health rollback requires observability"));
    }
    let slot = st
        .store
        .health_slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(409, "a health window is already active"))?;
    let _lock = st.store.lock_apply().await;
    let generation = versions::generation(&st.gateway)
        .await
        .map_err(api::apply_error)?;
    let changed = || ApiError::new(409, "the running configuration changed; reload it first");
    let old = st
        .store
        .version_document(previous)
        .await?
        .ok_or_else(changed)?;
    let running = st
        .gateway
        .get("/config")
        .await
        .map_err(|_| ApiError::new(502, "cannot read running configuration"))?;
    if st.store.current_version().await? != base
        || !running.status.is_success()
        || versions::normalized(old.as_bytes())
            .is_none_or(|v| Some(v) != versions::normalized(&running.body))
    {
        return Err(changed());
    }
    // The running document again: nothing to apply or to watch.
    if versions::same_document(&old, text) {
        return Ok(previous);
    }
    // Authorize both directions now. A version adopted from outside the
    // panel might refer to a path the panel may never apply.
    let old_doc: api::Document = serde_json::from_str(&old)
        .map(Arc::new)
        .map_err(|_| changed())?;
    let new_doc: api::Document = serde_json::from_str(text)
        .map(Arc::new)
        .map_err(|_| changed())?;
    api::guard_change(st, a, Some(&old_doc), &new_doc).await?;
    api::guard_change(st, a, Some(&new_doc), &old_doc).await?;
    let next = generation.checked_add(1).ok_or_else(changed)?;
    Counts::read(st, generation)
        .await
        .ok_or_else(|| ApiError::new(503, "health rollback needs gateway metrics"))?;
    st.store
        .audit(
            &a.name(),
            "config.health_requested",
            &format!("version {previous}"),
            json!(policy),
            &a.ip,
        )
        .await?;
    let id = versions::apply_at_locked(
        &st.store,
        &st.gateway,
        text,
        base,
        &a.name(),
        note,
        generation,
    )
    .await
    .map_err(api::apply_error)?;
    let baseline = Counts::read(st, next).await;
    let st = st.clone();
    actix_web::rt::spawn(async move {
        let _slot = slot;
        let target = format!("version {id}");
        let Some(before) = baseline else {
            st.store
                .audit_best_effort(
                    "system",
                    "config.health_unavailable",
                    &target,
                    json!({}),
                    "",
                )
                .await;
            return;
        };
        tokio::time::sleep(Duration::from_secs(u64::from(policy.window_seconds))).await;
        let counts = Counts::read(&st, next)
            .await
            .and_then(|end| end.since(&before));
        let action = match &counts {
            None => "config.health_unavailable",
            Some(c) if c.requests < u64::from(policy.min_requests) => "config.health_insufficient",
            Some(c) if !c.unhealthy(policy) => "config.health_passed",
            Some(_) => restore(&st, id, previous, &old, next).await,
        };
        st.store
            .audit_best_effort(
                "system",
                action,
                &target,
                json!({"previous": previous,"policy": policy, "counts":counts}),
                "",
            )
            .await;
    });
    Ok(id)
}

async fn restore(st: &Shared, id: i64, previous: i64, old: &str, generation: u64) -> &'static str {
    let _lock = st.store.lock_apply().await;
    // A restarted gateway can reuse a generation number. Verify the
    // administrator-assigned revision too, then pin the actual PUT.
    let Ok(status) = st.gateway.get("/status").await else {
        return "config.health_unavailable";
    };
    if !status.status.is_success() {
        return "config.health_unavailable";
    }
    let status = status.json();
    if status["revision"] != format!("admin-{id}")
        || status["generation"].as_u64() != Some(generation)
    {
        return "config.health_superseded";
    }
    let note = format!("automatic health rollback of version {id} to version {previous}");
    match versions::apply_at_locked(
        &st.store,
        &st.gateway,
        old,
        Some(id),
        "system",
        &note,
        generation,
    )
    .await
    {
        Ok(_) => "config.health_rollback",
        Err(versions::ApplyError::Conflict { .. }) => "config.health_superseded",
        Err(_) => "config.health_rollback_failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ployrix_gateway::metrics::{Metrics, UpstreamError};

    const POLICY: Policy = Policy {
        window_seconds: 30,
        min_requests: 4,
        error_percent: 50,
    };

    #[test]
    fn health_window_uses_only_new_responses_and_does_not_double_count() {
        let metrics = Metrics::new();
        metrics.reload(true, 23);
        let route = metrics.route("web", "r");
        for _ in 0..10 {
            route.observe(http::StatusCode::BAD_GATEWAY, 0.1);
        }
        let base = Counts::parse(&metrics.encode(), 23).expect("real baseline");
        assert_eq!(base.server_errors, 10);
        let delta = || {
            Counts::parse(&metrics.encode(), 23)
                .expect("real metrics")
                .since(&base)
                .expect("monotonic")
        };
        route.observe(http::StatusCode::SERVICE_UNAVAILABLE, 0.1);
        metrics.upstream_error("upstream", UpstreamError::NoHealthyTarget);
        assert!(
            !delta().unhealthy(POLICY),
            "one failure is below min_requests"
        );
        for _ in 0..3 {
            route.observe(http::StatusCode::OK, 0.01);
        }
        assert_eq!(delta().requests, 4);
        assert_eq!(delta().no_target, 1);
        assert!(!delta().unhealthy(POLICY), "one failed request, not two");
        metrics.upstream_error("upstream", UpstreamError::NoHealthyTarget);
        assert!(delta().unhealthy(POLICY), "no-target at the threshold");
        let later = Counts::parse(&metrics.encode(), 23).expect("baseline");
        let route_two = metrics.route("web", "second");
        for _ in 0..2 {
            route.observe(http::StatusCode::OK, 0.01);
            route_two.observe(http::StatusCode::BAD_GATEWAY, 0.01);
        }
        let end = Counts::parse(&metrics.encode(), 23).expect("new metrics");
        assert!(
            end.since(&later).expect("monotonic").unhealthy(POLICY),
            "5xx threshold across routes"
        );
    }

    #[test]
    fn health_window_refuses_truncation_overflow_resets_and_generation_changes() {
        let metrics = Metrics::new();
        metrics.reload(true, 4);
        metrics
            .route("web", "r")
            .observe(http::StatusCode::BAD_GATEWAY, 0.1);
        let text = metrics.encode();
        let base = Counts::parse(&text, 4).expect("baseline");
        assert!(Counts::parse(&text, 5).is_none());
        assert!(Counts::parse(&text.replace("# EOF", ""), 4).is_none());
        assert!(Counts::parse("", 4).is_none());
        assert!(
            Counts::parse(
                &format!("gateway_requests_total{{}} {}\n{text}", u64::MAX),
                4
            )
            .is_none()
        );
        assert!(Counts::default().since(&base).is_none());
    }
}
