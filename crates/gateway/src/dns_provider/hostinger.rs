//! Hostinger's DNS API v1 (`developers.hostinger.com`, `/api/dns/v1`).
//!
//! Only three calls are used, each on the challenge's own name and value:
//! the zone's records are read (`GET /zones/{domain}`, which also tells
//! whether the account holds the zone), a value is added
//! (`POST /zones/{domain}/records`, which only appends: other values of
//! the name are kept) and a value is removed (`DELETE /zones/{domain}`
//! with a filter naming the name, the type and the value, so only that
//! value goes). The zone-wide calls, `PUT` (which replaces whole sets by
//! default) and `reset`, are never made. Every change is read back.
//!
//! Hostinger's documentation asks not to change one name and type in
//! parallel; the gateway runs one DNS change at a time (`LOCK`).

use super::http::{Http, Reply, secret_header};
use super::{enc, no_zone, relative, unquoted};
use http::Method;
use ployrix_gateway_config::DnsProvider;
use serde_json::{Value, json};
use std::time::Duration;

const BASE: &str = "https://developers.hostinger.com";

/// Attempts of one call answered 429 (rate limit, 90 a minute per user),
/// or 5xx for a call that can be made twice (not an addition), and the
/// pause before the next one (growing).
const ATTEMPTS: u32 = 4;
const PAUSE: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(5)
};

pub(super) async fn run(
    p: &DnsProvider,
    secret: &str,
    name: &str,
    value: &str,
    op: super::Op,
) -> Result<(), String> {
    let http = Http::new(
        p.provider.label(),
        p.api_url.as_deref().unwrap_or(BASE),
        vec![secret_header("authorization", &format!("Bearer {secret}"))?],
    )?;
    let (zone, records) = zone(p, &http, name).await?;
    let rel = relative(name, &zone);
    let path = format!("/api/dns/v1/zones/{}", enc(&zone));
    let there = holds(&records, name, &rel, value);
    match op {
        super::Op::Present if there => Ok(()),
        super::Op::Present => {
            // No `ttl`: Hostinger keeps one TTL for every value of a name
            // and type, and the call would change it for the others.
            let body = json!({"name": rel, "type": "TXT", "content": value});
            call(&http, Method::POST, &format!("{path}/records"), Some(&body)).await?;
            let after = read(&http, &path).await?;
            if holds(&after, name, &rel, value) {
                Ok(())
            } else {
                Err(format!(
                    "Hostinger accepted the TXT record at {name} but does not list it"
                ))
            }
        }
        super::Op::Cleanup if !there => Ok(()),
        super::Op::Cleanup => {
            let body = json!({"filters": [{"name": rel, "type": "TXT", "content": value}]});
            let what = http.what(&Method::DELETE, &path);
            let r = send(&http, Method::DELETE, &path, Some(&body)).await?;
            // 404: no record holds the value any more (removed meanwhile).
            if !r.ok() && r.status != 404 {
                return Err(http.failed(&what, &r));
            }
            let after = read(&http, &path).await?;
            if holds(&after, name, &rel, value) {
                Err(format!(
                    "Hostinger still lists the TXT record at {name} after removing it"
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// The zone holding `name` (the longest the account has) and its records.
async fn zone(p: &DnsProvider, http: &Http, name: &str) -> Result<(String, Vec<Value>), String> {
    for c in super::candidates(p, name)? {
        let path = format!("/api/dns/v1/zones/{}", enc(&c));
        let r = send(http, Method::GET, &path, None).await?;
        match r.status {
            200..=299 => return Ok((c, records(http, &path, &r)?)),
            // Not a zone of this account (Hostinger answers 404, never 403).
            404 => {}
            _ => return Err(http.failed(&http.what(&Method::GET, &path), &r)),
        }
    }
    Err(no_zone(p, name))
}

async fn read(http: &Http, path: &str) -> Result<Vec<Value>, String> {
    let r = call(http, Method::GET, path, None).await?;
    records(http, path, &r)
}

/// The zone's record sets: a bare JSON array.
fn records(http: &Http, path: &str, r: &Reply) -> Result<Vec<Value>, String> {
    match r.json() {
        Value::Array(a) => Ok(a),
        _ => Err(format!(
            "{}: the answer is not a list of records",
            http.what(&Method::GET, path)
        )),
    }
}

/// Whether a TXT set at the name (relative, `@`, or in full) holds the
/// value; quotes around stored values are ignored.
fn holds(sets: &[Value], name: &str, rel: &str, value: &str) -> bool {
    sets.iter()
        .filter(|s| {
            s["type"] == "TXT"
                && s["name"].as_str().is_some_and(|n| {
                    let n = n.strip_suffix('.').unwrap_or(n);
                    n.eq_ignore_ascii_case(rel) || n.eq_ignore_ascii_case(name)
                })
        })
        .flat_map(|s| s["records"].as_array().into_iter().flatten())
        .any(|r| r["content"].as_str().is_some_and(|c| unquoted(c) == value))
}

/// A call that must succeed.
async fn call(
    http: &Http,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Reply, String> {
    let what = http.what(&method, path);
    let r = send(http, method, path, body).await?;
    if r.ok() {
        Ok(r)
    } else {
        Err(http.failed(&what, &r))
    }
}

/// A call, made again after a rate limit (the request was not taken) or,
/// unless it adds a value, a server error (an addition that failed late
/// may have been made: a second one could store the value twice); the
/// last answer is returned whatever its status.
async fn send(
    http: &Http,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Reply, String> {
    let mut attempt = 1;
    loop {
        let r = http.json(method.clone(), path, body, &[]).await?;
        let again = r.status == 429 || (method != Method::POST && (500..600).contains(&r.status));
        if !again || attempt == ATTEMPTS {
            return Ok(r);
        }
        tokio::time::sleep(PAUSE * attempt).await;
        attempt += 1;
    }
}
