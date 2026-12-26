//! Cloudflare's API v4 with an API token.

use http_body_util::{BodyExt, Full, Limited};
use ployrix_gateway_config::DnsProvider;
use serde_json::{Value, json};
use std::time::Duration;

const CLOUDFLARE: &str = "https://api.cloudflare.com/client/v4";
const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 1 << 20;
const TTL: u32 = 120;
/// Pages of 100 records read at most.
const MAX_PAGES: u32 = 10;

/// Publishes the TXT record `fqdn` (with the trailing dot) = `value`;
/// nothing to do when it is there already (an attempt that never cleaned
/// up).
pub(super) async fn present(p: &DnsProvider, fqdn: &str, value: &str) -> Result<(), String> {
    let api = Api::new(p).await?;
    let name = fqdn.trim_end_matches('.');
    let zone = api.zone(p, name).await?;
    if !mine(&api, &zone, name, value).await?.is_empty() {
        return Ok(());
    }
    api.call(
        http::Method::POST,
        &format!("/zones/{zone}/dns_records"),
        Some(json!({"type": "TXT", "name": name, "content": value, "ttl": TTL})),
    )
    .await
    .map(drop)
}

/// Removes the TXT records `fqdn` = `value` (others of the same name stay).
pub(super) async fn cleanup(p: &DnsProvider, fqdn: &str, value: &str) -> Result<(), String> {
    let api = Api::new(p).await?;
    let name = fqdn.trim_end_matches('.');
    let zone = api.zone(p, name).await?;
    for id in mine(&api, &zone, name, value).await? {
        api.call(
            http::Method::DELETE,
            &format!("/zones/{zone}/dns_records/{id}"),
            None,
        )
        .await?;
    }
    Ok(())
}

/// Ids of the TXT records `name` = `value`.
async fn mine(api: &Api, zone: &str, name: &str, value: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut complete = false;
    for page in 1..=MAX_PAGES {
        let batch = api
            .call(
                http::Method::GET,
                &format!(
                    "/zones/{zone}/dns_records?type=TXT&name={}&per_page=100&page={page}",
                    query(name)
                ),
                None,
            )
            .await?;
        let batch = batch.as_array().cloned().unwrap_or_default();
        let last = batch.len() < 100;
        found.extend(batch);
        if last {
            complete = true;
            break;
        }
    }
    if !complete {
        return Err(format!(
            "Cloudflare: more than {} TXT records at {name}",
            MAX_PAGES * 100
        ));
    }
    Ok(found
        .iter()
        .filter(|r| {
            // TXT content may come back quoted; the filter is checked
            // again here rather than trusted.
            r["content"].as_str().unwrap_or("").trim_matches('"') == value
                && r["type"].as_str().is_none_or(|t| t == "TXT")
                && r["name"]
                    .as_str()
                    .is_none_or(|n| n.trim_end_matches('.').eq_ignore_ascii_case(name))
        })
        .filter_map(|r| r["id"].as_str().filter(|i| plain_id(i)).map(str::to_owned))
        .collect())
}

struct Api {
    base: String,
    token: http::HeaderValue,
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<bytes::Bytes>,
    >,
}

fn plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Names are host names (letters, digits, `-`, `_`, `.`); anything else is
/// percent-encoded anyway.
fn query(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Api {
    async fn new(p: &DnsProvider) -> Result<Self, String> {
        let token = crate::tls::read_credential_file_async(&p.api_token_file)
            .await
            .map_err(|e| format!("DNS provider token file: {e}"))?;
        if token.trim().is_empty() {
            return Err("the DNS provider token file is empty".into());
        }
        let bearer = zeroize::Zeroizing::new(format!("Bearer {}", token.trim()));
        drop(token);
        let mut token = http::HeaderValue::try_from(bearer.as_str())
            .map_err(|_| "the DNS provider token is not a valid header".to_owned())?;
        token.set_sensitive(true);
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_platform_verifier(crate::tls::provider())
            .map_err(|e| format!("DNS provider TLS: {e}"))?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            base: p
                .api_url
                .as_deref()
                .unwrap_or(CLOUDFLARE)
                .trim_end_matches('/')
                .to_owned(),
            token,
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(connector),
        })
    }

    /// The configured zone, else the longest suffix of `name` that is an
    /// active zone of the account.
    async fn zone(&self, p: &DnsProvider, name: &str) -> Result<String, String> {
        if let Some(z) = &p.zone_id {
            return Ok(z.clone());
        }
        for candidate in super::candidates(p, name)? {
            let found = self
                .call(
                    http::Method::GET,
                    &format!("/zones?name={}&status=active", query(&candidate)),
                    None,
                )
                .await?;
            // Only a zone of exactly that name counts.
            if let Some(id) = found
                .as_array()
                .into_iter()
                .flatten()
                .find(|z| {
                    z["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(&candidate))
                })
                .and_then(|z| z["id"].as_str())
                .filter(|i| plain_id(i))
            {
                return Ok(id.to_owned());
            }
        }
        Err(format!(
            "no Cloudflare zone of this token holds {name} (set acme.dns_provider.zone_id, or give the token Zone:Read)"
        ))
    }

    /// One API call; the `result` of a successful answer.
    async fn call(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, String> {
        let what = format!(
            "Cloudflare {method} {}",
            path.split('?').next().unwrap_or("")
        );
        let req = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(http::header::AUTHORIZATION, self.token.clone())
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(bytes::Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))
            .map_err(|e| format!("{what}: {e}"))?;
        let call = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|e| format!("{what}: {e}"))?;
            let status = resp.status();
            let bytes = Limited::new(resp.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|e| format!("{what}: {e}"))?
                .to_bytes();
            let v: Value = serde_json::from_slice(&bytes)
                .map_err(|_| format!("{what}: HTTP {} without a JSON answer", status.as_u16()))?;
            if status.is_success() && v["success"] == true {
                return Ok(v["result"].clone());
            }
            // The API's own messages (never the token).
            let errors: Vec<String> = v["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .take(3)
                .map(|e| {
                    let m: String = e["message"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect();
                    match e["code"].as_u64() {
                        Some(code) => format!("[{code}] {m}"),
                        None => m,
                    }
                })
                .collect();
            Err(format!(
                "{what}: HTTP {} {}",
                status.as_u16(),
                errors.join("; ")
            ))
        };
        tokio::time::timeout(TIMEOUT, call)
            .await
            .map_err(|_| format!("{what}: timed out"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Cloudflare's API in miniature: zones `example.com` (id `z1`), TXT
    /// records kept in memory; every call recorded with its token.
    async fn fake() -> (String, Arc<Mutex<Vec<String>>>) {
        use hyper::service::service_fn;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls: Arc<Mutex<Vec<String>>> = Arc::default();
        let records: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();
        let c = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (c, records) = (c.clone(), records.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let (c, records) = (c.clone(), records.clone());
                        async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let line = format!("{} {}", req.method(), req.uri());
                            c.lock().unwrap().push(format!("{line} {auth}"));
                            let method = req.method().clone();
                            let uri = req.uri().clone();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let ok = |result: Value| json!({"success": true, "errors": [], "result": result});
                            let answer = if auth != "Bearer tok-1" {
                                (
                                    403,
                                    json!({"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}),
                                )
                            } else if uri.path() == "/client/v4/zones" {
                                let q = uri.query().unwrap_or("");
                                (
                                    200,
                                    ok(if q.contains("name=example.com&") {
                                        json!([{"id": "z1", "name": "example.com"}])
                                    } else if q.contains("name=decoy.org&") {
                                        json!([{"id": "z9", "name": "other.org"}])
                                    } else {
                                        json!([])
                                    }),
                                )
                            } else if uri.path() == "/client/v4/zones/z1/dns_records"
                                && method == http::Method::POST
                            {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                let dup = records.lock().unwrap().iter().any(|r| {
                                    r.1 == v["name"].as_str().unwrap()
                                        && r.2 == v["content"].as_str().unwrap()
                                });
                                if dup {
                                    let e = json!({"success": false, "errors": [{"code": 81058, "message": "An identical record already exists."}]});
                                    let mut resp = http::Response::new(Full::new(
                                        bytes::Bytes::from(e.to_string()),
                                    ));
                                    *resp.status_mut() = http::StatusCode::BAD_REQUEST;
                                    return Ok::<_, std::convert::Infallible>(resp);
                                }
                                let id = format!("r{}", records.lock().unwrap().len());
                                records.lock().unwrap().push((
                                    id.clone(),
                                    v["name"].as_str().unwrap().into(),
                                    v["content"].as_str().unwrap().into(),
                                ));
                                (200, ok(json!({"id": id})))
                            } else if uri.path() == "/client/v4/zones/z1/dns_records" {
                                let list: Vec<Value> = records.lock().unwrap().iter().map(|(id, n, v)| json!({"id": id, "name": n, "content": format!("\"{v}\"")})).collect();
                                (200, ok(json!(list)))
                            } else if let Some(id) =
                                uri.path().strip_prefix("/client/v4/zones/z1/dns_records/")
                            {
                                records.lock().unwrap().retain(|r| r.0 != id);
                                (200, ok(json!({"id": id})))
                            } else {
                                (
                                    404,
                                    json!({"success": false, "errors": [{"message": "no route"}]}),
                                )
                            };
                            let mut resp = http::Response::new(Full::new(bytes::Bytes::from(
                                answer.1.to_string(),
                            )));
                            *resp.status_mut() = http::StatusCode::from_u16(answer.0).unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        (format!("http://{addr}/client/v4"), calls)
    }

    fn provider(dir: &std::path::Path, url: &str, token: &str) -> DnsProvider {
        let f = dir.join(format!("token-{}", token.len()));
        std::fs::write(&f, format!("{token}\n")).unwrap();
        DnsProvider {
            provider: ployrix_gateway_config::DnsProviderKind::Cloudflare,
            api_token_file: f,
            zone_id: None,
            zone: None,
            server: None,
            api_url: Some(url.into()),
            propagation_seconds: 0,
            propagation_check: None,
        }
    }

    #[tokio::test]
    async fn records_are_published_in_the_zone_found_and_removed_by_value() {
        let (url, calls) = fake().await;
        let dir = std::env::temp_dir().join(format!("pgw-cf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = provider(&dir, &url, "tok-1");
        present(&p, "_acme-challenge.a.example.com.", "v1")
            .await
            .unwrap();
        present(&p, "_acme-challenge.a.example.com.", "v2")
            .await
            .unwrap();
        cleanup(&p, "_acme-challenge.a.example.com.", "v1")
            .await
            .unwrap();
        let log = calls.lock().unwrap().clone();
        // a.example.com is not a zone, example.com is.
        assert!(
            log.iter().any(|l| l.contains("/zones?name=a.example.com&")),
            "{log:?}"
        );
        assert!(
            log.iter()
                .any(|l| l.contains("POST /client/v4/zones/z1/dns_records")),
            "{log:?}"
        );
        let deletes: Vec<_> = log.iter().filter(|l| l.starts_with("DELETE")).collect();
        assert_eq!(deletes.len(), 1, "only the record with the value: {log:?}");
        assert!(deletes[0].contains("/dns_records/r0"), "{log:?}");
        assert!(
            !log.iter()
                .any(|l| l.contains("_acme-challenge.a.example.com&status")),
            "never looked up as a zone"
        );

        // A refused token is reported with the API's message, not the token.
        let bad = provider(&dir, &url, "secret-token-xyz");
        let e = present(&bad, "_acme-challenge.a.example.com.", "v")
            .await
            .unwrap_err();
        assert!(
            e.contains("403") && e.contains("Invalid access token"),
            "{e}"
        );
        assert!(!e.contains("secret-token-xyz"), "{e}");

        // No zone of the account holds the name.
        let e = present(&p, "_acme-challenge.other.org.", "v")
            .await
            .unwrap_err();
        assert!(e.contains("no Cloudflare zone"), "{e}");
        // A zone of another name in the answer is not taken.
        let e = present(&p, "_acme-challenge.decoy.org.", "v")
            .await
            .unwrap_err();
        assert!(e.contains("no Cloudflare zone"), "{e}");
        // Published again (a crash before cleanup): not an error.
        present(&p, "_acme-challenge.a.example.com.", "v2")
            .await
            .unwrap();
        let empty = provider(&dir, &url, "   ");
        let e = present(&empty, "_acme-challenge.a.example.com.", "v")
            .await
            .unwrap_err();
        assert!(e.contains("empty"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
