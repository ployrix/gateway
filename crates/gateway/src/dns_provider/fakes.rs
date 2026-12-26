//! Each provider against a miniature of its API (the documented paths,
//! fields and quoting), through the same scenario: two values at one name,
//! published twice, removed one at a time.

use super::{cleanup, present};
use http::{HeaderMap, Method};
use http_body_util::BodyExt;
use ployrix_gateway_config::{DnsProvider, DnsProviderKind as K};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const NAME: &str = "_acme-challenge.a.example.com.";
const REL: &str = "_acme-challenge.a";
const FQDN: &str = "_acme-challenge.a.example.com";

/// The values stored at NAME (as the API stores them) and the next id.
#[derive(Default)]
struct State {
    values: Vec<(u64, String)>,
    next: u64,
}

impl State {
    fn add(&mut self, v: String) -> u64 {
        self.next += 1;
        self.values.push((self.next, v));
        self.next
    }
    fn texts(&self) -> Vec<String> {
        self.values.iter().map(|(_, v)| v.clone()).collect()
    }
}

type Handler =
    Arc<dyn Fn(&Method, &str, &HeaderMap, &[u8], &mut State) -> (u16, String) + Send + Sync>;

async fn serve(h: Handler) -> (String, Arc<Mutex<State>>) {
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state: Arc<Mutex<State>> = Arc::default();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (h, st) = (h.clone(), st.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (h, st) = (h.clone(), st.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        let pq = parts
                            .uri
                            .path_and_query()
                            .map(|p| p.as_str().to_owned())
                            .unwrap_or_default();
                        let (code, text) = h(
                            &parts.method,
                            &pq,
                            &parts.headers,
                            &body,
                            &mut st.lock().unwrap(),
                        );
                        let mut resp = http::Response::new(http_body_util::Full::new(
                            bytes::Bytes::from(text),
                        ));
                        *resp.status_mut() = http::StatusCode::from_u16(code).unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    (url, state)
}

fn provider(kind: K, url: &str, secret: &str) -> DnsProvider {
    let dir = std::env::temp_dir().join(format!("pgw-dns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // One file per call: tests run in parallel, and a shared name let one
    // test read another's file while it was being rewritten (empty).
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let f = dir.join(format!("{kind:?}-{n}"));
    std::fs::write(&f, format!("{secret}\n")).unwrap();
    DnsProvider {
        provider: kind,
        api_token_file: f,
        zone_id: None,
        zone: None,
        server: None,
        api_url: Some(url.into()),
        propagation_seconds: 0,
        propagation_check: None,
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

fn body(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

/// Present v1 twice and v2, check both; clean v1 twice, check v2 alone;
/// clean v2, check nothing is left; a wrong secret is refused without
/// being echoed.
async fn scenario(kind: K, h: Handler, secret: &str, stored: fn(&str) -> String) {
    let (url, state) = serve(h).await;
    let p = provider(kind, &url, secret);
    for v in ["v1", "v1", "v2"] {
        present(&p, NAME, v)
            .await
            .unwrap_or_else(|e| panic!("{kind:?} present {v}: {e}"));
    }
    assert_eq!(
        state.lock().unwrap().texts(),
        [stored("v1"), stored("v2")],
        "{kind:?}"
    );
    for _ in 0..2 {
        cleanup(&p, NAME, "v1")
            .await
            .unwrap_or_else(|e| panic!("{kind:?} cleanup: {e}"));
    }
    assert_eq!(state.lock().unwrap().texts(), [stored("v2")], "{kind:?}");
    cleanup(&p, NAME, "v2").await.unwrap();
    assert!(state.lock().unwrap().values.is_empty(), "{kind:?}");

    let bad = provider(kind, &url, "wrong:secret-xyz");
    let e = present(&bad, NAME, "v").await.unwrap_err();
    assert!(!e.contains("secret-xyz"), "{kind:?}: {e}");
}

fn raw(v: &str) -> String {
    v.to_owned()
}

fn q(v: &str) -> String {
    format!("\"{v}\"")
}

#[tokio::test]
async fn digitalocean() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Bearer do-tok" {
            return (
                401,
                json!({"id": "unauthorized", "message": "Unable to authenticate you"}).to_string(),
            );
        }
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        match (m.as_str(), path) {
            ("GET", "/domains/example.com") => {
                (200, json!({"domain": {"name": "example.com"}}).to_string())
            }
            ("GET", p) if p.starts_with("/domains/") && !p.contains("/records") => (
                404,
                json!({"id": "not_found", "message": "not found"}).to_string(),
            ),
            ("GET", "/domains/example.com/records") => {
                assert!(
                    query.contains(&format!("name={FQDN}")) && query.contains("type=TXT"),
                    "{query}"
                );
                let recs: Vec<Value> = st
                    .values
                    .iter()
                    .map(|(id, v)| json!({"id": id, "type": "TXT", "name": REL, "data": v}))
                    .collect();
                (200, json!({"domain_records": recs}).to_string())
            }
            ("POST", "/domains/example.com/records") => {
                let v = body(b);
                assert_eq!(
                    (v["name"].as_str(), v["type"].as_str()),
                    (Some(REL), Some("TXT"))
                );
                let id = st.add(v["data"].as_str().unwrap().into());
                (201, json!({"domain_record": {"id": id}}).to_string())
            }
            ("DELETE", p) => {
                let id: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
                st.values.retain(|(i, _)| *i != id);
                (204, String::new())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Digitalocean, h, "do-tok", raw).await;
}

#[tokio::test]
async fn vultr() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Bearer vu-tok" {
            return (
                401,
                json!({"error": "Invalid API token.", "status": 401}).to_string(),
            );
        }
        let path = pq.split('?').next().unwrap();
        match (m.as_str(), path) {
            ("GET", "/domains/example.com") => (
                200,
                json!({"domain": {"domain": "example.com"}}).to_string(),
            ),
            ("GET", "/domains/example.com/records") => {
                let mut recs: Vec<Value> = st.values.iter().map(|(id, v)| json!({"id": format!("r-{id}"), "type": "TXT", "name": REL, "data": v})).collect();
                recs.push(json!({"id": "other", "type": "A", "name": REL, "data": "1.2.3.4"}));
                (200, json!({"records": recs, "meta": {"total": recs.len(), "links": {"next": "", "prev": ""}}}).to_string())
            }
            ("GET", _) => (
                404,
                json!({"error": "Domain not found", "status": 404}).to_string(),
            ),
            ("POST", "/domains/example.com/records") => {
                let v = body(b);
                assert_eq!(v["name"], REL);
                let id = st.add(v["data"].as_str().unwrap().into());
                (
                    201,
                    json!({"record": {"id": format!("r-{id}")}}).to_string(),
                )
            }
            ("DELETE", p) => {
                let id: u64 = p.rsplit("/r-").next().unwrap().parse().unwrap();
                st.values.retain(|(i, _)| *i != id);
                (204, String::new())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Vultr, h, "vu-tok", q).await;
}

#[tokio::test]
async fn linode() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Bearer li-tok" {
            return (
                401,
                json!({"errors": [{"reason": "Invalid Token"}]}).to_string(),
            );
        }
        let path = pq.split('?').next().unwrap();
        let filter = body(header(hd, "x-filter").as_bytes());
        match (m.as_str(), path) {
            ("GET", "/domains") => {
                let data = if filter["domain"] == "example.com" {
                    json!([{"id": 7, "domain": "example.com"}])
                } else {
                    json!([])
                };
                (
                    200,
                    json!({"data": data, "page": 1, "pages": 1}).to_string(),
                )
            }
            ("GET", "/domains/7/records") => {
                assert_eq!(filter["type"], "TXT");
                let recs: Vec<Value> = st
                    .values
                    .iter()
                    .map(|(id, v)| json!({"id": id, "type": "TXT", "name": REL, "target": v}))
                    .collect();
                (
                    200,
                    json!({"data": recs, "page": 1, "pages": 1}).to_string(),
                )
            }
            ("POST", "/domains/7/records") => {
                let v = body(b);
                let id = st.add(v["target"].as_str().unwrap().into());
                (200, json!({"id": id}).to_string())
            }
            ("DELETE", p) => {
                let id: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
                st.values.retain(|(i, _)| *i != id);
                (200, "{}".into())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Linode, h, "li-tok", raw).await;
}

#[tokio::test]
async fn porkbun() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if (header(hd, "x-api-key"), header(hd, "x-secret-api-key")) != ("pk1_a", "sk1_b") {
            return (
                400,
                json!({"status": "ERROR", "message": "Invalid API key. (002)"}).to_string(),
            );
        }
        assert_eq!(m, Method::POST);
        let _ = body(b);
        match pq {
            "/dns/retrieve/example.com" => {
                (200, json!({"status": "SUCCESS", "records": []}).to_string())
            }
            p if p.starts_with("/dns/retrieve/") => (
                400,
                json!({"status": "ERROR", "message": "Invalid domain."}).to_string(),
            ),
            p if p == format!("/dns/retrieveByNameType/example.com/TXT/{REL}") => {
                let recs: Vec<Value> = st.values.iter().map(|(id, v)| json!({"id": id.to_string(), "type": "TXT", "name": FQDN, "content": v})).collect();
                (
                    200,
                    json!({"status": "SUCCESS", "records": recs}).to_string(),
                )
            }
            "/dns/create/example.com" => {
                let v = body(b);
                assert_eq!(v["name"], REL);
                let id = st.add(v["content"].as_str().unwrap().into());
                (200, json!({"status": "SUCCESS", "id": id}).to_string())
            }
            p if p.starts_with("/dns/delete/example.com/") => {
                let id: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
                st.values.retain(|(i, _)| *i != id);
                (200, json!({"status": "SUCCESS"}).to_string())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Porkbun, h, "pk1_a:sk1_b", raw).await;
}

#[tokio::test]
async fn desec() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Token de-tok" {
            return (401, json!({"detail": "Invalid token."}).to_string());
        }
        let set = format!("/domains/example.com/rrsets/{REL}/TXT/");
        match (m.as_str(), pq) {
            ("GET", p) if p.starts_with("/domains/?owns_qname=") => {
                assert!(p.ends_with(FQDN), "{p}");
                (
                    200,
                    json!([{"name": "example.com", "minimum_ttl": 3600}]).to_string(),
                )
            }
            ("GET", p) if p == set => {
                if st.values.is_empty() {
                    return (404, json!({"detail": "Not found."}).to_string());
                }
                (
                    200,
                    json!({"subname": REL, "type": "TXT", "records": st.texts()}).to_string(),
                )
            }
            ("POST", "/domains/example.com/rrsets/") => {
                let v = body(b);
                assert_eq!(
                    (v["subname"].as_str(), v["ttl"].as_u64()),
                    (Some(REL), Some(3600))
                );
                assert!(st.values.is_empty(), "POST over an existing set");
                for r in v["records"].as_array().unwrap() {
                    st.add(r.as_str().unwrap().into());
                }
                (201, v.to_string())
            }
            ("PATCH", p) if p == set => {
                let v = body(b);
                st.values.clear();
                for r in v["records"].as_array().unwrap() {
                    st.add(r.as_str().unwrap().into());
                }
                if st.values.is_empty() {
                    (204, String::new())
                } else {
                    (200, v.to_string())
                }
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Desec, h, "de-tok", q).await;
}

#[tokio::test]
async fn gandi() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Bearer pat_g" {
            return (
                403,
                json!({"code": 403, "message": "Access was denied to this resource."}).to_string(),
            );
        }
        let set = format!("/domains/example.com/records/{REL}/TXT");
        match (m.as_str(), pq) {
            ("GET", "/domains/example.com") => (200, json!({"fqdn": "example.com"}).to_string()),
            ("GET", p) if p == set => {
                if st.values.is_empty() {
                    return (
                        404,
                        json!({"code": 404, "message": "Can't find the DNS record"}).to_string(),
                    );
                }
                (200, json!({"rrset_name": REL, "rrset_type": "TXT", "rrset_ttl": 300, "rrset_values": st.texts()}).to_string())
            }
            ("GET", _) => (
                404,
                json!({"code": 404, "message": "The resource could not be found."}).to_string(),
            ),
            ("PUT", p) if p == set => {
                let v = body(b);
                assert_eq!(v["rrset_ttl"], 300);
                st.values.clear();
                for r in v["rrset_values"].as_array().unwrap() {
                    st.add(r.as_str().unwrap().into());
                }
                (201, json!({"message": "DNS Record Created"}).to_string())
            }
            ("DELETE", p) if p == set => {
                st.values.clear();
                (204, String::new())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Gandi, h, "pat_g", raw).await;
}

#[tokio::test]
async fn hetzner() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        if header(hd, "authorization") != "Bearer hz-tok" {
            return (
                401,
                json!({"error": {"code": "unauthorized", "message": "unable to authenticate"}})
                    .to_string(),
            );
        }
        let set = format!("/zones/example.com/rrsets/{REL}/TXT");
        let running = json!({"action": {"id": 9, "status": "running", "error": null}});
        match (m.as_str(), pq) {
            ("GET", "/zones/example.com") => (
                200,
                json!({"zone": {"id": 1, "name": "example.com"}}).to_string(),
            ),
            ("GET", p) if p == set => {
                if st.values.is_empty() {
                    return (
                        404,
                        json!({"error": {"code": "not_found", "message": "rrset not found"}})
                            .to_string(),
                    );
                }
                let recs: Vec<Value> = st
                    .texts()
                    .into_iter()
                    .map(|v| json!({"value": v}))
                    .collect();
                (
                    200,
                    json!({"rrset": {"name": REL, "type": "TXT", "records": recs}}).to_string(),
                )
            }
            ("GET", "/actions/9") => (
                200,
                json!({"action": {"id": 9, "status": "success", "error": null}}).to_string(),
            ),
            ("GET", _) => (
                404,
                json!({"error": {"code": "not_found", "message": "zone not found"}}).to_string(),
            ),
            ("POST", p) if p == format!("{set}/actions/add_records") => {
                let v = body(b);
                st.add(v["records"][0]["value"].as_str().unwrap().into());
                (201, running.to_string())
            }
            ("POST", p) if p == format!("{set}/actions/remove_records") => {
                let v = body(b);
                let gone = v["records"][0]["value"].as_str().unwrap().to_owned();
                st.values.retain(|(_, x)| *x != gone);
                (201, running.to_string())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Hetzner, h, "hz-tok", q).await;
}

#[tokio::test]
async fn route53() {
    let h: Handler = Arc::new(|m, pq, hd, b, st| {
        let auth = header(hd, "authorization");
        if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/")
            || header(hd, "x-amz-date").len() != 16
        {
            return (403, "<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>".into());
        }
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        match (m.as_str(), path) {
            ("GET", "/2013-04-01/hostedzonesbyname") => {
                // Zones are listed from the name on: a.example.com's
                // answer starts with example.com, which is not it.
                let zone = |id: &str, name: &str, private: bool| format!(
                    "<HostedZone><Id>/hostedzone/{id}</Id><Name>{name}</Name><Config><PrivateZone>{private}</PrivateZone></Config></HostedZone>");
                let zones = if query.contains("dnsname=example.com") {
                    zone("ZPRIV", "example.com.", true) + &zone("Z1", "example.com.", false)
                } else {
                    zone("Z1", "example.com.", false)
                };
                (200, format!("<ListHostedZonesByNameResponse><HostedZones>{zones}</HostedZones></ListHostedZonesByNameResponse>"))
            }
            ("GET", "/2013-04-01/hostedzone/Z1/rrset") => {
                assert!(query.contains("type=TXT"), "{query}");
                let set = if st.values.is_empty() {
                    "<ResourceRecordSet><Name>b.example.com.</Name><Type>A</Type></ResourceRecordSet>".to_owned()
                } else {
                    let vals: String = st.texts().iter().map(|v| format!("<ResourceRecord><Value>{v}</Value></ResourceRecord>")).collect();
                    format!("<ResourceRecordSet><Name>{FQDN}.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>{vals}</ResourceRecords></ResourceRecordSet>")
                };
                (200, format!("<ListResourceRecordSetsResponse><ResourceRecordSets>{set}</ResourceRecordSets></ListResourceRecordSetsResponse>"))
            }
            ("POST", "/2013-04-01/hostedzone/Z1/rrset/") => {
                // Changes apply together or not at all: DELETE names the
                // set exactly, CREATE needs it absent.
                let x = String::from_utf8_lossy(b).into_owned();
                let mut set = st.texts();
                for c in super::route53::element(&x, "Change") {
                    let action = super::route53::element(&c, "Action").remove(0);
                    let vals = super::route53::element(&c, "Value");
                    match action.as_str() {
                        "DELETE" if vals == set => set.clear(),
                        "CREATE" if set.is_empty() => set = vals,
                        _ => return (400, "<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>Tried to change a set that is not as named</Message></Error></ErrorResponse>".into()),
                    }
                }
                st.values.clear();
                for v in set {
                    st.add(v);
                }
                (200, "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".into())
            }
            ("GET", "/2013-04-01/change/C1") => (200, "<GetChangeResponse><ChangeInfo><Id>/change/C1</Id><Status>INSYNC</Status></ChangeInfo></GetChangeResponse>".into()),
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    scenario(K::Route53, h, "AKIDTEST:secret", q).await;
}

#[tokio::test]
async fn a_zone_set_in_the_configuration_is_the_only_one_tried() {
    let h: Handler = Arc::new(|m, pq, _hd, _b, _st| match (m.as_str(), pq) {
        ("GET", "/zones/example.com") => (200, "{}".into()),
        _ => panic!("tried {m} {pq}"),
    });
    let (url, _) = serve(h).await;
    let mut p = provider(K::Hetzner, &url, "hz-tok");
    p.zone = Some("example.org".into());
    let e = present(&p, NAME, "v").await.unwrap_err();
    assert!(e.contains("not in the configured zone"), "{e}");
}

/// Another client rewrites the set right after the gateway's first write
/// (dropping the gateway's value): the gateway notices on its re-read and
/// writes again from the fresh set, keeping the other client's value.
#[tokio::test]
async fn a_set_rewritten_by_another_client_is_written_again() {
    let h: Handler = Arc::new(|m, pq, _hd, b, st| {
        let set = format!("/domains/example.com/records/{REL}/TXT");
        match (m.as_str(), pq) {
            ("GET", "/domains/example.com") => (200, "{}".into()),
            ("GET", p) if p == set => {
                if st.values.is_empty() {
                    return (404, "{}".into());
                }
                (200, json!({"rrset_values": st.texts()}).to_string())
            }
            ("GET", "/domains/a.example.com") => (404, "{}".into()),
            ("PUT", p) if p == set => {
                st.values.clear();
                if st.next == 0 {
                    // The other client wins the first race.
                    st.add("foreign".into());
                } else {
                    for r in body(b)["rrset_values"].as_array().unwrap() {
                        st.add(r.as_str().unwrap().into());
                    }
                }
                (201, "{}".into())
            }
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    let (url, state) = serve(h).await;
    present(&provider(K::Gandi, &url, "pat_g"), NAME, "mine")
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().texts(), ["foreign", "mine"]);
}

/// Route 53 refuses a batch whose DELETE no longer matches (the set
/// changed after the read): the gateway reads again and succeeds.
#[tokio::test]
async fn a_route53_batch_refused_after_a_concurrent_change_is_made_again() {
    let h: Handler = Arc::new(|m, pq, _hd, b, st| {
        let (path, _) = pq.split_once('?').unwrap_or((pq, ""));
        match (m.as_str(), path) {
            ("GET", "/2013-04-01/hostedzonesbyname") => (200, "<HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones>".into()),
            ("GET", "/2013-04-01/hostedzone/Z1/rrset") => {
                let vals: String = st.texts().iter().map(|v| format!("<Value>{v}</Value>")).collect();
                let reply = format!("<ResourceRecordSet><Name>{FQDN}.</Name><Type>TXT</Type><TTL>60</TTL>{vals}</ResourceRecordSet>");
                if st.next == 1 {
                    // Changed by someone else right after this read.
                    st.add("\"late\"".into());
                }
                (200, reply)
            }
            ("POST", _) => {
                let x = String::from_utf8_lossy(b).into_owned();
                let mut set = st.texts();
                for c in super::route53::element(&x, "Change") {
                    let vals = super::route53::element(&c, "Value");
                    match super::route53::element(&c, "Action")[0].as_str() {
                        "DELETE" if vals == set => set.clear(),
                        "CREATE" if set.is_empty() => set = vals,
                        _ => return (400, "<Error><Code>InvalidChangeBatch</Code></Error>".into()),
                    }
                }
                st.values.clear();
                for v in set {
                    st.add(v);
                }
                (200, "<ChangeInfo><Id>/change/C1</Id></ChangeInfo>".into())
            }
            ("GET", "/2013-04-01/change/C1") => (200, "<Status>INSYNC</Status>".into()),
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    let (url, state) = serve(h).await;
    state.lock().unwrap().add("\"first\"".into());
    present(&provider(K::Route53, &url, "AKIDTEST:secret"), NAME, "mine")
        .await
        .unwrap();
    assert_eq!(
        state.lock().unwrap().texts(),
        ["\"first\"", "\"late\"", "\"mine\""]
    );
}

/// Hetzner answering the set read with `status` (a 404 when empty), and
/// adding the value asked for.
fn hetzner_with(status: u16) -> Handler {
    Arc::new(move |m, pq, _hd, b, st| {
        let set = format!("/zones/example.com/rrsets/{REL}/TXT");
        let done = json!({"action": {"id": 9, "status": "success", "error": null}});
        match (m.as_str(), pq) {
            ("GET", "/zones/example.com") => (200, json!({"zone": {"id": 1}}).to_string()),
            ("GET", p) if p == set && status != 200 => (
                status,
                json!({"error": {"code": "x", "message": "server trouble"}}).to_string(),
            ),
            ("GET", p) if p == set && st.values.is_empty() => (404, "{}".into()),
            ("GET", p) if p == set => {
                let recs: Vec<Value> = st
                    .texts()
                    .into_iter()
                    .map(|v| json!({"value": v}))
                    .collect();
                (200, json!({"rrset": {"records": recs}}).to_string())
            }
            ("POST", p) if p == format!("{set}/actions/add_records") => {
                st.add(body(b)["records"][0]["value"].as_str().unwrap().into());
                (201, done.to_string())
            }
            // Other zone candidates do not exist.
            ("GET", p) if !p.contains("/rrsets/") => (404, "{}".into()),
            _ => panic!("unexpected {m} {pq}"),
        }
    })
}

/// A failed read is reported, never taken as "no value to remove" (which
/// would leave the record behind with no error).
#[tokio::test]
async fn a_failed_read_before_a_cleanup_is_an_error() {
    let (url, _) = serve(hetzner_with(500)).await;
    let e = cleanup(&provider(K::Hetzner, &url, "hz-tok"), NAME, "v")
        .await
        .unwrap_err();
    assert!(e.contains("500") || e.contains("server trouble"), "{e}");
}

/// Names are compared in lower case: a mixed-case name is inside the
/// configured zone and written under its lower-case relative name.
#[tokio::test]
async fn a_mixed_case_name_is_in_its_zone() {
    let (url, state) = serve(hetzner_with(200)).await;
    let mut p = provider(K::Hetzner, &url, "hz-tok");
    p.zone = Some("example.com".into());
    present(&p, "_ACME-Challenge.A.Example.COM.", "v")
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().texts(), ["\"v\""]);
}

/// Route 53 refuses a change while an earlier one of the set is still
/// being applied: the gateway waits and makes it again.
#[tokio::test]
async fn a_route53_change_refused_while_another_is_pending_is_made_again() {
    let h: Handler = Arc::new(|m, pq, _hd, b, st| {
        let (path, _) = pq.split_once('?').unwrap_or((pq, ""));
        match (m.as_str(), path) {
            ("GET", "/2013-04-01/hostedzonesbyname") => (200, "<HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></HostedZones>".into()),
            ("GET", "/2013-04-01/hostedzone/Z1/rrset") => (200, String::new()),
            ("POST", _) if st.next == 0 => {
                st.next = 1;
                (400, "<ErrorResponse><Error><Code>PriorRequestNotComplete</Code><Message>The request was rejected because Route 53 was still processing a prior request.</Message></Error></ErrorResponse>".into())
            }
            ("POST", _) => {
                let x = String::from_utf8_lossy(b).into_owned();
                for v in super::route53::element(&x, "Value") {
                    st.add(v);
                }
                (200, "<ChangeInfo><Id>/change/C1</Id></ChangeInfo>".into())
            }
            ("GET", "/2013-04-01/change/C1") => (200, "<Status>INSYNC</Status>".into()),
            _ => panic!("unexpected {m} {pq}"),
        }
    });
    let (url, state) = serve(h).await;
    present(&provider(K::Route53, &url, "AKIDTEST:secret"), NAME, "mine")
        .await
        .unwrap();
    assert_eq!(state.lock().unwrap().texts(), ["\"mine\""]);
}

/// A scheme's default port is not part of the signed host (hyper leaves
/// it out of the Host header, so a signature over it would not match).
#[test]
fn the_signed_host_has_no_default_port() {
    let h = |u: &str| {
        super::http::Http::new("x", u, Vec::new())
            .unwrap()
            .signed_host()
            .to_owned()
    };
    assert_eq!(h("https://route53.example:443/v1"), "route53.example");
    assert_eq!(h("https://route53.example:8443"), "route53.example:8443");
    assert_eq!(h("http://127.0.0.1:80"), "127.0.0.1");
}

/// Names a challenge cannot have never reach a provider: `@` is the zone
/// apex for most APIs, so `@.example.com` would be written at the apex.
#[tokio::test]
async fn names_a_challenge_cannot_have_are_refused_before_any_call() {
    let h: Handler = Arc::new(|m, pq, _hd, _b, _st| panic!("called {m} {pq}"));
    let (url, _) = serve(h).await;
    let p = provider(K::Hetzner, &url, "hz-tok");
    for bad in [
        "@.example.com.",
        "a..example.com.",
        ".",
        "",
        "a b.example.com.",
        "a/../b.example.com.",
    ] {
        let e = present(&p, bad, "v").await.unwrap_err();
        assert!(e.contains("not a DNS name"), "{bad}: {e}");
        assert!(cleanup(&p, bad, "v").await.is_err(), "{bad}");
    }
}

/// Hostinger's DNS API v1 as documented: the zone's record sets as a bare
/// array, `POST …/records` appends one value, `DELETE` with filters
/// removes by name, type and (here always) value; `PUT` and `reset`, which
/// replace sets or the zone, must never be called. The zone also holds
/// unrelated records, which must come out of every scenario unchanged.
mod hostinger {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    const ZONE: &str = "/api/dns/v1/zones/example.com";

    fn unrelated() -> Vec<Value> {
        vec![
            json!({"name": "@", "type": "A", "ttl": 300,
                   "records": [{"content": "192.0.2.1", "is_disabled": false}]}),
            json!({"name": "@", "type": "TXT", "ttl": 3600,
                   "records": [{"content": "\"v=spf1 -all\"", "is_disabled": false}]}),
            json!({"name": "_acme-challenge.b", "type": "TXT", "ttl": 300,
                   "records": [{"content": "\"someone-else\"", "is_disabled": false}]}),
            json!({"name": "www", "type": "CNAME", "ttl": 300,
                   "records": [{"content": "example.com.", "is_disabled": false}]}),
        ]
    }

    /// The mock: the zone `example.com` (unrelated records plus the TXT
    /// values in `State`, returned quoted as a DNS server shows them);
    /// `fail` decides an answer before the normal one (for errors).
    /// An answer to give instead of the normal one, if any.
    type Fail = Arc<dyn Fn(&Method, &str) -> Option<(u16, String)> + Send + Sync>;

    fn api(fail: Fail, busy: Arc<AtomicU32>) -> Handler {
        Arc::new(move |m, pq, hd, b, st| {
            // One change at a time per name and type, as Hostinger asks.
            assert_eq!(busy.fetch_add(1, Ordering::SeqCst), 0, "parallel calls");
            let out = (|| {
                if header(hd, "authorization") != "Bearer hst-tok" {
                    return (
                        401,
                        json!({"message": "Unauthenticated.", "correlation_id": "c1"}).to_string(),
                    );
                }
                if let Some(r) = fail(m, pq) {
                    return r;
                }
                match (m.as_str(), pq) {
                    ("GET", ZONE) => {
                        let mut sets = unrelated();
                        if !st.values.is_empty() {
                            let recs: Vec<Value> = st
                                .values
                                .iter()
                                .map(|(_, v)| json!({"content": format!("\"{v}\""), "is_disabled": false}))
                                .collect();
                            sets.push(
                                json!({"name": REL, "type": "TXT", "ttl": 14400, "records": recs}),
                            );
                        }
                        (200, Value::Array(sets).to_string())
                    }
                    ("GET", p) if p.starts_with("/api/dns/v1/zones/") => (
                        404,
                        json!({"message": "Not found", "correlation_id": "c2"}).to_string(),
                    ),
                    ("POST", "/api/dns/v1/zones/example.com/records") => {
                        let v = body(b);
                        assert_eq!(v["name"], REL, "{v}");
                        assert_eq!(v["type"], "TXT", "{v}");
                        assert!(v.get("ttl").is_none(), "ttl would change the set's: {v}");
                        st.add(v["content"].as_str().unwrap().into());
                        (200, json!({"message": "Request accepted"}).to_string())
                    }
                    ("DELETE", ZONE) => {
                        let v = body(b);
                        let f = &v["filters"][0];
                        assert_eq!(v["filters"].as_array().map(Vec::len), Some(1), "{v}");
                        assert_eq!(
                            (f["name"].as_str(), f["type"].as_str()),
                            (Some(REL), Some("TXT"))
                        );
                        // Without content every value at the name would go.
                        let c = f["content"].as_str().expect("a delete names its value");
                        let c = c.trim_matches('"');
                        let Some(i) = st.values.iter().position(|(_, x)| x == c) else {
                            return (404, json!({"message": "Not found"}).to_string());
                        };
                        st.values.remove(i);
                        (200, json!({"message": "Request accepted"}).to_string())
                    }
                    _ => panic!("unexpected {m} {pq} (zone-wide calls are never made)"),
                }
            })();
            busy.fetch_sub(1, Ordering::SeqCst);
            out
        })
    }

    fn plain() -> Handler {
        api(Arc::new(|_, _| None), Arc::default())
    }

    #[tokio::test]
    async fn two_values_one_name_published_and_removed() {
        scenario(K::Hostinger, plain(), "hst-tok", raw).await;
    }

    /// `example.com` and `*.example.com` validated at once: two orders'
    /// values published concurrently, both kept, then removed; unrelated
    /// records untouched throughout (the mock keeps them fixed and would
    /// panic on a call able to replace them).
    #[tokio::test]
    async fn concurrent_challenges_keep_each_other_and_the_zone() {
        let (url, state) = serve(plain()).await;
        let p = provider(K::Hostinger, &url, "hst-tok");
        let (a, b) = tokio::join!(present(&p, NAME, "apex"), present(&p, NAME, "wild"));
        a.unwrap();
        b.unwrap();
        let mut got = state.lock().unwrap().texts();
        got.sort();
        assert_eq!(got, ["apex", "wild"]);
        let (a, b) = tokio::join!(cleanup(&p, NAME, "apex"), cleanup(&p, NAME, "wild"));
        a.unwrap();
        b.unwrap();
        assert!(state.lock().unwrap().values.is_empty());
    }

    /// A sub-zone the account does not hold (404) is skipped for its parent.
    #[tokio::test]
    async fn the_longest_zone_the_account_holds_is_used() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let s = seen.clone();
        let h = api(
            Arc::new(move |m, pq| {
                if *m == Method::GET {
                    s.lock().unwrap().push(pq.to_owned());
                }
                None
            }),
            Arc::default(),
        );
        let (url, state) = serve(h).await;
        let p = provider(K::Hostinger, &url, "hst-tok");
        present(&p, NAME, "v").await.unwrap();
        assert_eq!(state.lock().unwrap().texts(), ["v"]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], "/api/dns/v1/zones/a.example.com");
        assert_eq!(seen[1], ZONE);
    }

    /// 429 (the 90-a-minute limit) is waited out; a read failing with 500
    /// is made again; an addition failing with 500 is not (it may have
    /// been stored), and the failure names the call, not the token.
    #[tokio::test]
    async fn rate_limits_and_server_errors() {
        let n = Arc::new(AtomicU32::new(0));
        let c = n.clone();
        let h = api(
            Arc::new(move |m, _| {
                let k = c.fetch_add(1, Ordering::SeqCst);
                match (m.as_str(), k) {
                    (_, 0) => Some((429, json!({"message": "Too Many Attempts."}).to_string())),
                    ("GET", 1) => Some((500, json!({"message": "oops"}).to_string())),
                    _ => None,
                }
            }),
            Arc::default(),
        );
        let (url, state) = serve(h).await;
        let p = provider(K::Hostinger, &url, "hst-tok");
        present(&p, NAME, "v").await.unwrap();
        assert_eq!(state.lock().unwrap().texts(), ["v"]);

        let h = api(
            Arc::new(|m, _| {
                (*m == Method::POST).then(|| (500, json!({"message": "Server Error"}).to_string()))
            }),
            Arc::default(),
        );
        let (url, state) = serve(h).await;
        let p = provider(K::Hostinger, &url, "hst-tok");
        let e = present(&p, NAME, "v").await.unwrap_err();
        assert!(e.contains("HTTP 500") && e.contains("Server Error"), "{e}");
        assert!(!e.contains("hst-tok"), "{e}");
        assert!(state.lock().unwrap().values.is_empty());
    }

    /// An addition the API accepts but does not list, and a removal it
    /// accepts but does not make, are errors (each change is read back).
    #[tokio::test]
    async fn changes_are_read_back() {
        let h: Handler = Arc::new(|m, pq, _, _, _| match (m.as_str(), pq) {
            ("GET", ZONE) => (200, "[]".into()),
            ("POST", _) => (200, json!({"message": "Request accepted"}).to_string()),
            ("GET", _) => (404, "{}".into()),
            _ => panic!("unexpected {m} {pq}"),
        });
        let (url, _) = serve(h).await;
        let p = provider(K::Hostinger, &url, "t");
        let e = present(&p, NAME, "v").await.unwrap_err();
        assert!(e.contains("does not list it"), "{e}");

        let stuck = json!([{"name": REL, "type": "TXT", "ttl": 60,
                            "records": [{"content": "\"v\"", "is_disabled": false}]}])
        .to_string();
        let h: Handler = Arc::new(move |m, pq, _, _, _| match (m.as_str(), pq) {
            ("GET", ZONE) => (200, stuck.clone()),
            ("DELETE", ZONE) => (200, json!({"message": "Request accepted"}).to_string()),
            ("GET", _) => (404, "{}".into()),
            _ => panic!("unexpected {m} {pq}"),
        });
        let (url, _) = serve(h).await;
        let p = provider(K::Hostinger, &url, "t");
        let e = cleanup(&p, NAME, "v").await.unwrap_err();
        assert!(e.contains("still lists"), "{e}");
    }

    /// A disabled value in the set makes Hostinger refuse the removal
    /// (409): reported, nothing else touched.
    #[tokio::test]
    async fn a_refused_removal_is_reported() {
        let h = api(
            Arc::new(|m, _| {
                (*m == Method::DELETE).then(|| {
                    (
                        409,
                        json!({"message": "The record set has disabled records"}).to_string(),
                    )
                })
            }),
            Arc::default(),
        );
        let (url, state) = serve(h).await;
        let p = provider(K::Hostinger, &url, "hst-tok");
        present(&p, NAME, "v").await.unwrap();
        let e = cleanup(&p, NAME, "v").await.unwrap_err();
        assert!(
            e.contains("HTTP 409") && e.contains("disabled records"),
            "{e}"
        );
        assert_eq!(state.lock().unwrap().texts(), ["v"]);
    }
}

mod acme_dns {
    use super::*;

    const REGISTERED: &str = r#"{"username": "u-1", "password": "adns-tok",
        "fulldomain": "s-1.auth.test", "subdomain": "s-1", "allowfrom": []}"#;

    /// Keeps the two newest values, and removes none.
    fn api() -> Handler {
        Arc::new(|m, pq, hd, b, st| {
            assert_eq!((m.as_str(), pq), ("POST", "/update"));
            if (header(hd, "x-api-user"), header(hd, "x-api-key")) != ("u-1", "adns-tok") {
                return (401, json!({"error": "forbidden"}).to_string());
            }
            let b = body(b);
            assert_eq!(b["subdomain"], "s-1");
            let txt = b["txt"].as_str().unwrap_or("").to_owned();
            if txt.len() != 43 {
                return (400, json!({"error": "bad_txt"}).to_string());
            }
            st.add(txt.clone());
            if st.values.len() > 2 {
                st.values.remove(0);
            }
            (200, json!({"txt": txt}).to_string())
        })
    }

    #[tokio::test]
    async fn two_values_at_a_time() {
        let (url, state) = serve(api()).await;
        let p = provider(K::AcmeDns, &url, REGISTERED);
        let [a, b, c] = ["a", "b", "c"].map(|v| v.repeat(43));
        let there = || state.lock().unwrap().texts();
        // One the server refuses takes no place.
        let e = present(&p, NAME, "short").await.unwrap_err();
        assert!(e.contains("HTTP 400") && e.contains("bad_txt"), "{e}");
        present(&p, NAME, &a).await.unwrap();
        present(&p, NAME, &b).await.unwrap();
        // It would push out the first, which its order still needs.
        let e = present(&p, NAME, &c).await.unwrap_err();
        assert!(e.contains("two are in use"), "{e}");
        assert_eq!(there(), [a.clone(), b.clone()]);
        cleanup(&p, NAME, &a).await.unwrap();
        present(&p, NAME, &c).await.unwrap();
        assert_eq!(there(), [b.clone(), c.clone()]);
        cleanup(&p, NAME, &b).await.unwrap();
        cleanup(&p, NAME, &c).await.unwrap();

        let p = provider(
            K::AcmeDns,
            &url,
            &REGISTERED.replace("adns-tok", "other-tok"),
        );
        let e = present(&p, NAME, &a).await.unwrap_err();
        assert!(e.contains("HTTP 401") && !e.contains("other-tok"), "{e}");
    }
}
