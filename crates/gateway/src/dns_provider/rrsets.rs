//! Providers that keep a name's TXT values as one set: deSEC, Gandi and
//! Hetzner. The set is read, the value added or removed, the set written
//! back (Hetzner has add and remove operations of its own).

use super::http::{Http, secret_header};
use super::{Op, enc, no_zone, quoted, relative, unquoted};
use http::Method;
use ployrix_gateway_config::{DnsProvider, DnsProviderKind as K};
use serde_json::{Value, json};
use std::time::Duration;

/// Longest wait for a Hetzner action to finish.
const ACTION_WAIT: Duration = Duration::from_secs(60);

pub(super) async fn run(
    p: &DnsProvider,
    secret: &str,
    name: &str,
    value: &str,
    op: Op,
) -> Result<(), String> {
    let (base, auth) = match p.provider {
        K::Desec => (
            "https://desec.io/api/v1",
            secret_header("authorization", &format!("Token {secret}"))?,
        ),
        K::Gandi => (
            "https://api.gandi.net/v5/livedns",
            secret_header("authorization", &format!("Bearer {secret}"))?,
        ),
        K::Hetzner => (
            "https://api.hetzner.cloud/v1",
            secret_header("authorization", &format!("Bearer {secret}"))?,
        ),
        _ => unreachable!("rrset providers only"),
    };
    let http = Http::new(
        p.provider.label(),
        p.api_url.as_deref().unwrap_or(base),
        vec![auth],
    )?;
    let (zone, ttl) = zone(p, &http, name).await?;
    let rel = relative(name, &zone);
    match p.provider {
        K::Hetzner => hetzner(&http, &zone, &rel, value, op).await,
        _ => {
            // Read, change, write, read again: another client writing the
            // same set in between would undo the change; it is made once
            // more from a fresh read, then reported.
            for attempt in 0..2 {
                let current = read(p, &http, &zone, &rel).await?;
                let has = current.iter().any(|v| unquoted(v) == value);
                let next: Vec<String> = match op {
                    Op::Present if has => return Ok(()),
                    Op::Present => current.iter().cloned().chain([stored(p, value)]).collect(),
                    Op::Cleanup if !has => return Ok(()),
                    Op::Cleanup => current
                        .into_iter()
                        .filter(|v| unquoted(v) != value)
                        .collect(),
                };
                write(p, &http, &zone, &rel, ttl, &next, op).await?;
                let after = read(p, &http, &zone, &rel).await?;
                if after.iter().any(|v| unquoted(v) == value) == (op == Op::Present) {
                    return Ok(());
                }
                tracing::warn!(
                    provider = p.provider.label(),
                    attempt,
                    "DNS-01: the TXT set changed under the gateway's write; again"
                );
            }
            Err(format!(
                "{}: the TXT set at {name} keeps changing under the gateway's writes (another client edits it)",
                p.provider.label()
            ))
        }
    }
}

/// How the provider stores a TXT value.
fn stored(p: &DnsProvider, value: &str) -> String {
    match p.provider {
        K::Desec => quoted(value),
        _ => value.to_owned(),
    }
}

/// The zone holding `name`, and the TTL to give new sets.
async fn zone(p: &DnsProvider, http: &Http, name: &str) -> Result<(String, u64), String> {
    if p.provider == K::Desec && p.zone.is_none() {
        // deSEC names the domain responsible for a name in one call.
        let v = http
            .expect(
                Method::GET,
                &format!("/domains/?owns_qname={}", enc(name)),
                None,
                &[],
            )
            .await?;
        let d = v
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| no_zone(p, name))?;
        let zone = d["name"]
            .as_str()
            .filter(|z| name == *z || name.ends_with(&format!(".{z}")))
            .ok_or_else(|| no_zone(p, name))?;
        return Ok((zone.to_owned(), desec_ttl(d)));
    }
    for c in super::candidates(p, name)? {
        let path = match p.provider {
            K::Desec => format!("/domains/{}/", enc(&c)),
            K::Gandi => format!("/domains/{}", enc(&c)),
            K::Hetzner => format!("/zones/{}", enc(&c)),
            _ => unreachable!(),
        };
        let r = http.json(Method::GET, &path, None, &[]).await?;
        match r.status {
            200..=299 => {
                let ttl = match p.provider {
                    K::Desec => desec_ttl(&r.json()),
                    K::Gandi => 300,
                    _ => 60,
                };
                return Ok((c, ttl));
            }
            // Gandi answers 403 for a domain of another account.
            403 if p.provider == K::Gandi => {}
            404 => {}
            _ => return Err(http.failed(&http.what(&Method::GET, &path), &r)),
        }
    }
    Err(no_zone(p, name))
}

fn desec_ttl(domain: &Value) -> u64 {
    domain["minimum_ttl"]
        .as_u64()
        .unwrap_or(3600)
        .clamp(60, 86_400)
}

fn path(p: &DnsProvider, zone: &str, rel: &str) -> String {
    match p.provider {
        K::Desec => format!("/domains/{}/rrsets/{}/TXT/", enc(zone), enc(rel)),
        K::Gandi => format!("/domains/{}/records/{}/TXT", enc(zone), enc(rel)),
        _ => unreachable!(),
    }
}

/// The set's values; empty when there is none.
async fn read(p: &DnsProvider, http: &Http, zone: &str, rel: &str) -> Result<Vec<String>, String> {
    let path = path(p, zone, rel);
    let r = http.json(Method::GET, &path, None, &[]).await?;
    if r.status == 404 {
        return Ok(Vec::new());
    }
    if !r.ok() {
        return Err(http.failed(&http.what(&Method::GET, &path), &r));
    }
    let v = r.json();
    let key = if p.provider == K::Desec {
        "records"
    } else {
        "rrset_values"
    };
    Ok(v[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect())
}

async fn write(
    p: &DnsProvider,
    http: &Http,
    zone: &str,
    rel: &str,
    ttl: u64,
    values: &[String],
    op: Op,
) -> Result<(), String> {
    let path = path(p, zone, rel);
    let (method, url, body) = match (p.provider, values.is_empty(), op) {
        // An empty list deletes the set.
        (K::Desec, true, _) => (Method::PATCH, path, Some(json!({"records": []}))),
        (K::Desec, false, Op::Present) if values.len() == 1 => (
            Method::POST,
            format!("/domains/{}/rrsets/", enc(zone)),
            Some(json!({"subname": rel, "type": "TXT", "ttl": ttl, "records": values})),
        ),
        (K::Desec, false, _) => (Method::PATCH, path, Some(json!({"records": values}))),
        (K::Gandi, true, _) => (Method::DELETE, path, None),
        (K::Gandi, false, _) => (
            Method::PUT,
            path,
            Some(json!({"rrset_values": values, "rrset_ttl": ttl})),
        ),
        _ => unreachable!(),
    };
    let what = http.what(&method, &url);
    let r = http.json(method, &url, body.as_ref(), &[]).await?;
    if r.ok() || (op == Op::Cleanup && r.status == 404) {
        Ok(())
    } else {
        Err(http.failed(&what, &r))
    }
}

/// Hetzner's Cloud API adds and removes values itself; both answer with
/// an action that is followed until it ends.
async fn hetzner(http: &Http, zone: &str, rel: &str, value: &str, op: Op) -> Result<(), String> {
    let set = format!("/zones/{}/rrsets/{}/TXT", enc(zone), enc(rel));
    let r = http.json(Method::GET, &set, None, &[]).await?;
    // Only "no such set" means the value is absent; any other failure is
    // reported, never taken as "nothing to remove".
    if !r.ok() && r.status != 404 {
        return Err(http.failed(&format!("GET {set}"), &r));
    }
    let has = r.ok()
        && r.json()["rrset"]["records"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["value"].as_str().is_some_and(|v| unquoted(v) == value));
    let (action, body) = match op {
        Op::Present if has => return Ok(()),
        Op::Present => (
            "add_records",
            json!({"ttl": 60, "records": [{"value": quoted(value)}]}),
        ),
        Op::Cleanup if !has => return Ok(()),
        Op::Cleanup => (
            "remove_records",
            json!({"records": [{"value": quoted(value)}]}),
        ),
    };
    let v = http
        .expect(
            Method::POST,
            &format!("{set}/actions/{action}"),
            Some(&body),
            &[],
        )
        .await?;
    let deadline = tokio::time::Instant::now() + ACTION_WAIT;
    let mut a = v["action"].clone();
    loop {
        match a["status"].as_str() {
            Some("success") => return Ok(()),
            Some("running") => {}
            _ => {
                let m: String = a["error"]["message"]
                    .as_str()
                    .unwrap_or("no reason given")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect();
                return Err(format!("Hetzner {action}: {m}"));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("Hetzner {action}: still running after 60 s"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let id = super::id_of(&a["id"]).ok_or("Hetzner: an action without an id")?;
        a = http
            .expect(Method::GET, &format!("/actions/{id}"), None, &[])
            .await?["action"]
            .clone();
    }
}
