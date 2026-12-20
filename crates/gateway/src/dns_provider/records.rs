//! Providers that keep each TXT value as its own record with an id:
//! DigitalOcean, Vultr, Linode and Porkbun. `present` adds a record when
//! the value is not there yet; `cleanup` deletes the records holding it.

use super::http::{Http, secret_header};
use super::{Op, enc, id_of, no_zone, quoted, relative, unquoted};
use http::{HeaderName, HeaderValue, Method};
use ployrix_gateway_config::{DnsProvider, DnsProviderKind as K};
use serde_json::{Value, json};

/// Pages read when listing records.
const MAX_PAGES: usize = 10;

struct Zone {
    /// The zone's apex name.
    name: String,
    /// What the API's paths name it by (the name, or Linode's id).
    key: String,
}

struct Rec {
    id: String,
    value: String,
}

pub(super) async fn run(
    p: &DnsProvider,
    secret: &str,
    name: &str,
    value: &str,
    op: Op,
) -> Result<(), String> {
    let http = client(p, secret)?;
    let zone = zone(p, &http, name).await?;
    let rel = relative(name, &zone.name);
    let found = list(p, &http, &zone, name, &rel).await?;
    let mine: Vec<&Rec> = found
        .iter()
        .filter(|r| unquoted(&r.value) == value)
        .collect();
    match op {
        Op::Present if !mine.is_empty() => Ok(()),
        Op::Present => create(p, &http, &zone, name, &rel, value).await,
        Op::Cleanup => {
            for r in mine {
                delete(p, &http, &zone, &r.id).await?;
            }
            Ok(())
        }
    }
}

fn client(p: &DnsProvider, secret: &str) -> Result<Http, String> {
    let (base, auth) = match p.provider {
        K::Digitalocean => (
            "https://api.digitalocean.com/v2",
            vec![secret_header("authorization", &format!("Bearer {secret}"))?],
        ),
        K::Vultr => (
            "https://api.vultr.com/v2",
            vec![secret_header("authorization", &format!("Bearer {secret}"))?],
        ),
        K::Linode => (
            "https://api.linode.com/v4",
            vec![secret_header("authorization", &format!("Bearer {secret}"))?],
        ),
        K::Porkbun => {
            let (key, sec) = super::pair(p, secret)?;
            (
                "https://api.porkbun.com/api/json/v3",
                vec![
                    secret_header("x-api-key", key)?,
                    secret_header("x-secret-api-key", sec)?,
                ],
            )
        }
        _ => unreachable!("records providers only"),
    };
    Http::new(
        p.provider.label(),
        p.api_url.as_deref().unwrap_or(base),
        auth,
    )
}

fn filter(v: &Value) -> Result<[(HeaderName, HeaderValue); 1], String> {
    Ok([(
        HeaderName::from_static("x-filter"),
        HeaderValue::try_from(v.to_string()).map_err(|e| e.to_string())?,
    )])
}

async fn zone(p: &DnsProvider, http: &Http, name: &str) -> Result<Zone, String> {
    let mut last = None;
    for c in super::candidates(p, name)? {
        let r = match p.provider {
            K::Digitalocean | K::Vultr => {
                http.json(Method::GET, &format!("/domains/{}", enc(&c)), None, &[])
                    .await?
            }
            K::Linode => {
                let r = http
                    .json(
                        Method::GET,
                        "/domains",
                        None,
                        &filter(&json!({"domain": c}))?,
                    )
                    .await?;
                if r.ok() {
                    let v = r.json();
                    let hit = v["data"].as_array().into_iter().flatten().find(|d| {
                        d["domain"]
                            .as_str()
                            .is_some_and(|n| n.eq_ignore_ascii_case(&c))
                    });
                    if let Some(id) = hit.and_then(|d| id_of(&d["id"])) {
                        return Ok(Zone { name: c, key: id });
                    }
                    continue;
                }
                r
            }
            K::Porkbun => {
                let r = http
                    .json(
                        Method::POST,
                        &format!("/dns/retrieve/{}", enc(&c)),
                        Some(&json!({})),
                        &[],
                    )
                    .await?;
                if r.ok() && r.json()["status"] == "SUCCESS" {
                    return Ok(Zone {
                        key: c.clone(),
                        name: c,
                    });
                }
                // Porkbun answers 400 for a domain that is not the
                // account's, and for a bad key: keep the message.
                last = Some(http.failed(&http.what(&Method::POST, "/dns/retrieve"), &r));
                continue;
            }
            _ => unreachable!(),
        };
        match r.status {
            200..=299 => {
                return Ok(Zone {
                    key: c.clone(),
                    name: c,
                });
            }
            404 => {}
            _ => return Err(http.failed(&http.what(&Method::GET, "/domains"), &r)),
        }
    }
    Err(match last {
        Some(m) => format!("{} ({m})", no_zone(p, name)),
        None => no_zone(p, name),
    })
}

/// The TXT records at `name`.
async fn list(
    p: &DnsProvider,
    http: &Http,
    z: &Zone,
    name: &str,
    rel: &str,
) -> Result<Vec<Rec>, String> {
    let mut out = Vec::new();
    // Set when the last page read was the last one.
    let mut complete = false;
    match p.provider {
        K::Digitalocean => {
            for page in 1..=MAX_PAGES {
                let v = http
                    .expect(
                        Method::GET,
                        &format!(
                            "/domains/{}/records?type=TXT&name={}&per_page=200&page={page}",
                            enc(&z.key),
                            enc(name)
                        ),
                        None,
                        &[],
                    )
                    .await?;
                let batch = v["domain_records"].as_array().cloned().unwrap_or_default();
                let n = batch.len();
                out.extend(batch.iter().filter_map(|r| {
                    (r["type"] == "TXT"
                        && r["name"].as_str().is_some_and(|n| {
                            n.eq_ignore_ascii_case(rel) || n.eq_ignore_ascii_case(name)
                        }))
                    .then(|| rec(&r["id"], &r["data"]))
                    .flatten()
                }));
                if n < 200 {
                    complete = true;
                    break;
                }
            }
        }
        K::Vultr => {
            let mut cursor = String::new();
            for _ in 0..MAX_PAGES {
                let v = http
                    .expect(
                        Method::GET,
                        &format!("/domains/{}/records?per_page=500{}", enc(&z.key), cursor),
                        None,
                        &[],
                    )
                    .await?;
                out.extend(
                    v["records"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|r| {
                            r["type"] == "TXT"
                                && r["name"]
                                    .as_str()
                                    .is_some_and(|n| n.eq_ignore_ascii_case(rel))
                        })
                        .filter_map(|r| rec(&r["id"], &r["data"])),
                );
                match v["meta"]["links"]["next"].as_str() {
                    Some(next) if !next.is_empty() => cursor = format!("&cursor={}", enc(next)),
                    _ => {
                        complete = true;
                        break;
                    }
                }
            }
        }
        K::Linode => {
            for page in 1..=MAX_PAGES {
                let v = http
                    .expect(
                        Method::GET,
                        &format!("/domains/{}/records?page={page}&page_size=500", z.key),
                        None,
                        &filter(&json!({"type": "TXT"}))?,
                    )
                    .await?;
                out.extend(
                    v["data"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|r| {
                            r["type"] == "TXT"
                                && r["name"].as_str().is_some_and(|n| {
                                    n.eq_ignore_ascii_case(rel) || n.eq_ignore_ascii_case(name)
                                })
                        })
                        .filter_map(|r| rec(&r["id"], &r["target"])),
                );
                if v["pages"].as_u64().is_none_or(|pages| page as u64 >= pages) {
                    complete = true;
                    break;
                }
            }
        }
        K::Porkbun => {
            let sub = if rel == "@" { "" } else { rel };
            let v = http
                .expect(
                    Method::POST,
                    &format!("/dns/retrieveByNameType/{}/TXT/{}", enc(&z.key), enc(sub)),
                    Some(&json!({})),
                    &[],
                )
                .await?;
            out.extend(
                v["records"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| {
                        r["type"] == "TXT"
                            && r["name"]
                                .as_str()
                                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                    })
                    .filter_map(|r| rec(&r["id"], &r["content"])),
            );
            complete = true;
        }
        _ => unreachable!(),
    }
    if !complete {
        return Err(format!(
            "{}: more records at {name} than {MAX_PAGES} pages hold",
            p.provider.label()
        ));
    }
    Ok(out)
}

fn rec(id: &Value, value: &Value) -> Option<Rec> {
    Some(Rec {
        id: id_of(id)?,
        value: value.as_str()?.to_owned(),
    })
}

async fn create(
    p: &DnsProvider,
    http: &Http,
    z: &Zone,
    name: &str,
    rel: &str,
    value: &str,
) -> Result<(), String> {
    let (path, body) = match p.provider {
        K::Digitalocean => (
            format!("/domains/{}/records", enc(&z.key)),
            json!({"type": "TXT", "name": rel, "data": value, "ttl": 60}),
        ),
        K::Vultr => (
            format!("/domains/{}/records", enc(&z.key)),
            json!({"type": "TXT", "name": rel, "data": quoted(value), "ttl": 120, "priority": 0}),
        ),
        K::Linode => (
            format!("/domains/{}/records", z.key),
            json!({"type": "TXT", "name": name, "target": value, "ttl_sec": 300}),
        ),
        K::Porkbun => (
            format!("/dns/create/{}", enc(&z.key)),
            json!({"type": "TXT", "name": if rel == "@" { "" } else { rel },
                   "content": value, "ttl": "600"}),
        ),
        _ => unreachable!(),
    };
    http.expect(Method::POST, &path, Some(&body), &[])
        .await
        .map(drop)
}

async fn delete(p: &DnsProvider, http: &Http, z: &Zone, id: &str) -> Result<(), String> {
    let (method, path, body) = match p.provider {
        K::Digitalocean | K::Vultr => (
            Method::DELETE,
            format!("/domains/{}/records/{id}", enc(&z.key)),
            None,
        ),
        K::Linode => (
            Method::DELETE,
            format!("/domains/{}/records/{id}", z.key),
            None,
        ),
        K::Porkbun => (
            Method::POST,
            format!("/dns/delete/{}/{id}", enc(&z.key)),
            Some(json!({})),
        ),
        _ => unreachable!(),
    };
    let what = http.what(&method, &path);
    let r = http.json(method, &path, body.as_ref(), &[]).await?;
    // Gone already: what cleanup wants.
    if r.ok() || r.status == 404 {
        Ok(())
    } else {
        Err(http.failed(&what, &r))
    }
}
