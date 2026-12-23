//! Canary rollout: a share of an upstream's traffic for some of its
//! targets, made with the gateway's own target weights (no new data-plane
//! feature). Each step is a configuration version with preview and
//! rollback: start or move (1–99 %), promote (100 %: only the canary
//! targets stay) or abort (0 %: the canary targets leave).

use ployrix_gateway_config::bounds::{MAX_TARGETS_PER_UPSTREAM, MAX_TOTAL_WEIGHT, MAX_WEIGHT};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub upstream: String,
    /// Target addresses that are the canary; ones the upstream lacks are added.
    pub canary: Vec<String>,
    /// The canary's share of new requests, 0–100.
    pub percent: u8,
}

#[derive(Debug)]
pub struct Plan {
    pub document: Value,
    pub notes: Vec<String>,
    /// The share the chosen weights give (weights are whole numbers).
    pub share: f64,
}

/// Per-target weights (stable, canary) whose canary share is nearest
/// `percent`, within the gateway's weight bounds; smallest weights win ties.
pub fn weights(percent: u8, stable: usize, canary: usize) -> Option<(u32, u32, f64)> {
    let p = f64::from(percent) / 100.0;
    let (n, m) = (stable as f64, canary as f64);
    let mut best: Option<(u32, u32, f64, f64)> = None;
    for ws in 1..=MAX_WEIGHT {
        // canary total / all = p  =>  wc = p n ws / ((1-p) m)
        let wc = (p * n * f64::from(ws) / ((1.0 - p) * m))
            .round()
            .clamp(1.0, f64::from(MAX_WEIGHT)) as u32;
        let total = stable as u64 * u64::from(ws) + canary as u64 * u64::from(wc);
        if total > u64::from(MAX_TOTAL_WEIGHT) {
            break;
        }
        let share = m * f64::from(wc) / total as f64;
        let err = (share - p).abs();
        if best.is_none_or(|b| err < b.3 - 1e-12) {
            best = Some((ws, wc, share, err));
        }
        if err < 1e-9 {
            break;
        }
    }
    best.map(|(ws, wc, share, _)| (ws, wc, share * 100.0))
}

fn pct(x: f64) -> String {
    let s = format!("{x:.1}");
    s.strip_suffix(".0").map_or(s.clone(), str::to_owned)
}

pub fn plan(doc: &Value, r: &Request) -> Result<Plan, String> {
    if r.percent > 100 {
        return Err("percent: 0 to 100".into());
    }
    if r.canary.is_empty() {
        return Err("canary: give at least one target address".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for a in &r.canary {
        if a.trim().is_empty() || !seen.insert(a.trim()) {
            return Err(format!("canary: {a:?} is empty or given twice"));
        }
    }
    let mut doc = doc.clone();
    let ups = doc["upstreams"]
        .as_array_mut()
        .ok_or("the configuration has no upstreams")?;
    let up = ups
        .iter_mut()
        .find(|u| u["id"] == r.upstream.as_str())
        .ok_or_else(|| format!("no upstream {}", r.upstream))?;
    let targets = up["targets"].as_array().cloned().unwrap_or_default();
    let is_canary = |t: &Value| t["address"].as_str().is_some_and(|a| seen.contains(a));
    let stable: Vec<Value> = targets.iter().filter(|t| !is_canary(t)).cloned().collect();
    let mut canary: Vec<Value> = targets.iter().filter(|t| is_canary(t)).cloned().collect();
    let mut notes = Vec::new();
    for a in &seen {
        if !canary.iter().any(|t| t["address"] == *a) {
            canary.push(json!({"address": a, "weight": 1}));
            if r.percent > 0 {
                notes.push(format!(
                    "target {a} added to upstream {}: it reaches its share within 30 seconds",
                    r.upstream
                ));
            }
        }
    }
    let (next, share) = match r.percent {
        0 => {
            let gone = canary.len();
            if stable.is_empty() {
                return Err("abort: the upstream would have no target left".into());
            }
            notes.push(format!(
                "abort: {gone} canary target(s) removed; the other targets keep their weights"
            ));
            (stable, 0.0)
        }
        100 => {
            notes.push(format!(
                "promote: {} other target(s) removed; the canary takes all traffic",
                stable.len()
            ));
            let mut c = canary;
            for t in &mut c {
                t["weight"] = json!(1);
            }
            (c, 100.0)
        }
        p => {
            if stable.is_empty() {
                return Err(
                    "every target is in the canary: nothing would keep the rest of the traffic"
                        .into(),
                );
            }
            if stable.len() + canary.len() > MAX_TARGETS_PER_UPSTREAM {
                return Err(format!(
                    "an upstream takes at most {MAX_TARGETS_PER_UPSTREAM} targets"
                ));
            }
            let (ws, wc, share) = weights(p, stable.len(), canary.len())
                .ok_or("no weights within the gateway's bounds give this share")?;
            let mut all = stable;
            for t in &mut all {
                t["weight"] = json!(ws);
            }
            for mut t in canary {
                t["weight"] = json!(wc);
                all.push(t);
            }
            notes.push(format!(
                "canary share {}% (asked {p}%): weight {ws} on each of the other targets, {wc} on each canary target",
                pct(share)
            ));
            (all, share)
        }
    };
    up["targets"] = json!(next);
    if r.percent > 0 && r.percent < 100 {
        match up["balancing"].as_str() {
            Some("consistent_hash") => notes.push(
                "consistent hashing: the share is of client addresses; a client stays on one side"
                    .into(),
            ),
            Some("least_connections") => notes.push(
                "least connections: the share is approximate (requests in flight are weighed)"
                    .into(),
            ),
            Some("strict_round_robin") => {}
            _ if up["targets"]
                .as_array()
                .is_some_and(|t| t.iter().all(|t| t["weight"] == up["targets"][0]["weight"])) =>
            {
                notes.push(
                    "equal weights: a target that is clearly slower than the others, or answers with errors, gets less than its share (strict_round_robin gives every one the same)"
                        .into(),
                );
            }
            _ => {}
        }
        if up["health_check"].is_null() {
            notes.push(
                "no health check on this upstream: a canary that cannot be reached is skipped, one that answers with errors keeps its share; add one before moving on".into(),
            );
        }
    }
    Ok(Plan {
        document: doc,
        notes,
        share,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({"upstreams": [{"id": "app", "tenant": "t", "balancing": "round_robin",
            "health_check": {"path": "/"},
            "targets": [{"address": "10.0.0.1:80", "weight": 1}, {"address": "10.0.0.2:80", "weight": 1}]}]})
    }

    fn req(canary: &[&str], percent: u8) -> Request {
        Request {
            upstream: "app".into(),
            canary: canary.iter().map(|s| (*s).into()).collect(),
            percent,
        }
    }

    fn weights_of(p: &Plan) -> Vec<(String, u64)> {
        p.document["upstreams"][0]["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["address"].as_str().unwrap().to_owned(),
                    t["weight"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn weights_give_the_share_within_bounds() {
        assert_eq!(weights(25, 2, 1), Some((3, 2, 25.0)));
        assert_eq!(weights(50, 1, 1), Some((1, 1, 50.0)));
        let (ws, wc, s) = weights(1, 1, 1).unwrap();
        assert_eq!((ws, wc), (99, 1));
        assert!((s - 1.0).abs() < 1e-9);
        // Many stable targets: still within the total weight.
        let (ws, wc, s) = weights(1, 1000, 1).unwrap();
        assert!(1000 * u64::from(ws) + u64::from(wc) <= u64::from(MAX_TOTAL_WEIGHT));
        assert!((s - 1.0).abs() < 0.5, "{s}");
        let (_, _, s) = weights(99, 1, 1).unwrap();
        assert!((s - 99.0).abs() < 1e-9);
    }

    #[test]
    fn start_move_promote_and_abort() {
        let start = plan(&doc(), &req(&["10.0.0.9:80"], 10)).unwrap();
        assert_eq!(start.share, 10.0);
        let w = weights_of(&start);
        assert_eq!(w.len(), 3);
        let canary = w.iter().find(|(a, _)| a == "10.0.0.9:80").unwrap().1;
        let other = w.iter().find(|(a, _)| a == "10.0.0.1:80").unwrap().1;
        assert_eq!(canary * 9, other * 2, "{w:?}");
        assert!(start.notes.iter().any(|n| n.contains("added")));

        let moved = plan(&start.document, &req(&["10.0.0.9:80"], 50)).unwrap();
        assert_eq!(moved.share, 50.0);

        let promoted = plan(&moved.document, &req(&["10.0.0.9:80"], 100)).unwrap();
        assert_eq!(weights_of(&promoted), vec![("10.0.0.9:80".into(), 1)]);

        let aborted = plan(&moved.document, &req(&["10.0.0.9:80"], 0)).unwrap();
        assert_eq!(weights_of(&aborted).len(), 2);
        assert!(weights_of(&aborted).iter().all(|(a, _)| a != "10.0.0.9:80"));
    }

    #[test]
    fn refusals_and_warnings() {
        assert!(
            plan(&doc(), &req(&[], 10))
                .unwrap_err()
                .contains("at least one")
        );
        assert!(plan(&doc(), &req(&["a:1", "a:1"], 10)).is_err());
        assert!(
            plan(&doc(), &req(&["10.0.0.1:80", "10.0.0.2:80"], 10))
                .unwrap_err()
                .contains("every target")
        );
        assert!(
            plan(&doc(), &req(&["10.0.0.1:80", "10.0.0.2:80"], 0))
                .unwrap_err()
                .contains("no target left")
        );
        assert!(
            plan(
                &doc(),
                &Request {
                    upstream: "x".into(),
                    canary: vec!["a:1".into()],
                    percent: 5
                }
            )
            .is_err()
        );
        assert!(plan(&doc(), &req(&["a:1"], 101)).is_err());
        let mut d = doc();
        d["upstreams"][0]["health_check"] = Value::Null;
        d["upstreams"][0]["balancing"] = json!("consistent_hash");
        let p = plan(&d, &req(&["10.0.0.9:80"], 10)).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("no health check")));
        assert!(p.notes.iter().any(|n| n.contains("client addresses")));
    }
}
