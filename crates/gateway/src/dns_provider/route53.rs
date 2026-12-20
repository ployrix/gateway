//! Amazon Route 53: requests signed with AWS Signature Version 4 (HMAC and
//! SHA-256 from `ring`), answers in XML. A name's TXT values are one set:
//! it is read, changed and written back with UPSERT, or deleted with its
//! exact current values when the last one goes.

use super::http::Http;
use super::{Op, enc, no_zone, quoted, unquoted};
use http::{HeaderName, HeaderValue, Method};
use ployrix_gateway_config::DnsProvider;
use ring::{digest, hmac};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BASE: &str = "https://route53.amazonaws.com";
const API: &str = "/2013-04-01";
const XMLNS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
const REGION: &str = "us-east-1";
const SERVICE: &str = "route53";
/// Longest wait for a change to reach Route 53's servers.
const SYNC_WAIT: Duration = Duration::from_secs(120);

struct Signer<'a> {
    key_id: &'a str,
    secret: &'a str,
}

/// Makes the change `op` asks for; the id of the change to wait for, or
/// none when there was nothing to do.
///
/// The old set is deleted exactly as read and the new one created in one
/// batch, which Route 53 applies atomically: if another client changed
/// the set in between, the batch is refused instead of overwriting it, and
/// is made again once from a fresh read.
/// Retries of a change refused because an earlier one is not done yet.
const BUSY_RETRIES: u64 = 5;

pub(super) async fn change_for(
    p: &DnsProvider,
    secret: &str,
    name: &str,
    value: &str,
    op: Op,
) -> Result<Option<String>, String> {
    let (key_id, secret) = super::pair(p, secret)?;
    let s = Signer { key_id, secret };
    let http = Http::new("Route 53", p.api_url.as_deref().unwrap_or(BASE), Vec::new())?;
    let zone = zone(p, &http, &s, name).await?;
    let fqdn = format!("{name}.");
    let (mut conflicts, mut busy) = (0, 0u64);
    loop {
        let (ttl, current) = read(&http, &s, &zone, &fqdn).await?;
        let has = current.iter().any(|v| unquoted(v) == value);
        let next: Vec<String> = match op {
            Op::Present if has => return Ok(None),
            Op::Present => current.iter().cloned().chain([quoted(value)]).collect(),
            Op::Cleanup if !has => return Ok(None),
            Op::Cleanup => current
                .iter()
                .filter(|v| unquoted(v) != value)
                .cloned()
                .collect(),
        };
        let mut changes = Vec::new();
        if let Some(ttl) = ttl.filter(|_| !current.is_empty()) {
            changes.push(("DELETE", current.as_slice(), ttl));
        }
        if !next.is_empty() {
            changes.push(("CREATE", next.as_slice(), ttl.unwrap_or(60)));
        }
        match change(&http, &s, &zone, &fqdn, &changes).await {
            Ok(id) => return Ok(Some(id)),
            Err(e) if conflicts == 0 && e.contains("InvalidChangeBatch") => conflicts += 1,
            // An earlier change of this set is still being applied, or the
            // API asks to slow down: wait and read again (a few times).
            Err(e)
                if busy < BUSY_RETRIES
                    && (e.contains("PriorRequestNotComplete") || e.contains("Throttling")) =>
            {
                busy += 1;
                tokio::time::sleep(Duration::from_secs(busy)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn call(
    http: &Http,
    s: &Signer<'_>,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Option<String>,
) -> Result<String, String> {
    let qs = canonical_query(query);
    let full = format!("{}{path}", http.base_path());
    let payload = body.unwrap_or_default();
    let headers = sign(
        s,
        &method,
        http.signed_host(),
        &full,
        &qs,
        payload.as_bytes(),
        SystemTime::now(),
    );
    let url = if qs.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{qs}")
    };
    let what = http.what(&method, path);
    let body = (!payload.is_empty()).then(|| ("text/xml", payload.into_bytes()));
    let r = http.send(method, &url, body, &headers).await?;
    if !r.ok() {
        return Err(http.failed(&what, &r));
    }
    Ok(String::from_utf8_lossy(&r.body).into_owned())
}

/// The id of the public hosted zone holding `name`.
async fn zone(p: &DnsProvider, http: &Http, s: &Signer<'_>, name: &str) -> Result<String, String> {
    for c in super::candidates(p, name)? {
        let xml = call(
            http,
            s,
            Method::GET,
            &format!("{API}/hostedzonesbyname"),
            &[("dnsname", &c), ("maxitems", "10")],
            None,
        )
        .await?;
        let want = format!("{c}.");
        for z in element(&xml, "HostedZone") {
            let zname = element(&z, "Name").into_iter().next().unwrap_or_default();
            let private = element(&z, "PrivateZone")
                .first()
                .is_some_and(|v| v == "true");
            if !private && zname.eq_ignore_ascii_case(&want) {
                let id = element(&z, "Id").into_iter().next().unwrap_or_default();
                let id = id.trim_start_matches("/hostedzone/");
                if super::id_of(&serde_json::Value::String(id.to_owned())).is_some() {
                    return Ok(id.to_owned());
                }
            }
        }
    }
    Err(no_zone(p, name))
}

/// The TTL and values of the TXT set at `fqdn`, if there is one.
async fn read(
    http: &Http,
    s: &Signer<'_>,
    zone: &str,
    fqdn: &str,
) -> Result<(Option<u32>, Vec<String>), String> {
    let xml = call(
        http,
        s,
        Method::GET,
        &format!("{API}/hostedzone/{}/rrset", enc(zone)),
        &[("name", fqdn), ("type", "TXT"), ("maxitems", "1")],
        None,
    )
    .await?;
    // The list starts at the name; the first set may be another one.
    for set in element(&xml, "ResourceRecordSet") {
        let n = element(&set, "Name").into_iter().next().unwrap_or_default();
        let t = element(&set, "Type").into_iter().next().unwrap_or_default();
        if n.eq_ignore_ascii_case(fqdn) && t == "TXT" {
            let ttl = element(&set, "TTL").first().and_then(|t| t.parse().ok());
            let values = element(&set, "Value");
            if values.len() >= MAX_ELEMENTS {
                return Err(format!(
                    "Route 53: {fqdn} holds {MAX_ELEMENTS} or more TXT values; not changed"
                ));
            }
            return Ok((ttl, values));
        }
    }
    Ok((None, Vec::new()))
}

/// Sends one batch of changes; its id.
async fn change(
    http: &Http,
    s: &Signer<'_>,
    zone: &str,
    fqdn: &str,
    changes: &[(&str, &[String], u32)],
) -> Result<String, String> {
    let changes: String = changes
        .iter()
        .map(|(action, values, ttl)| {
            let records: String = values
                .iter()
                .map(|v| {
                    format!(
                        "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                        escape(v)
                    )
                })
                .collect();
            format!(
                "<Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name>\
                 <Type>TXT</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords>\
                 </ResourceRecordSet></Change>",
                escape(fqdn)
            )
        })
        .collect();
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ChangeResourceRecordSetsRequest xmlns=\"{XMLNS}\"><ChangeBatch><Changes>{changes}\
         </Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
    );
    let xml = call(
        http,
        s,
        Method::POST,
        &format!("{API}/hostedzone/{}/rrset/", enc(zone)),
        &[],
        Some(body),
    )
    .await?;
    let id = element(&xml, "Id").into_iter().next().unwrap_or_default();
    Ok(id.trim_start_matches("/change/").to_owned())
}

/// Follows a change until Route 53 reports it on all its servers.
pub(super) async fn wait_in_sync(p: &DnsProvider, secret: &str, id: &str) -> Result<(), String> {
    let (key_id, secret) = super::pair(p, secret)?;
    let s = &Signer { key_id, secret };
    let http = &Http::new("Route 53", p.api_url.as_deref().unwrap_or(BASE), Vec::new())?;
    if super::id_of(&serde_json::Value::String(id.to_owned())).is_none() {
        return Err("Route 53: a change without a usable id".into());
    }
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        let xml = call(
            http,
            s,
            Method::GET,
            &format!("{API}/change/{id}"),
            &[],
            None,
        )
        .await?;
        if element(&xml, "Status")
            .first()
            .is_some_and(|s| s == "INSYNC")
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("Route 53: the change is not in sync after 120 s".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Elements read at most from one answer.
pub(super) const MAX_ELEMENTS: usize = 1_000;

/// The text of every `<tag>…</tag>` (not nested in itself), unescaped.
pub(super) fn element(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(unescape(&after[..j]));
        rest = &after[j + close.len()..];
        if out.len() >= MAX_ELEMENTS {
            break;
        }
    }
    out
}

pub(super) fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `k=v&…` sorted by key, each part percent-encoded as SigV4 wants.
fn canonical_query(q: &[(&str, &str)]) -> String {
    let mut parts: Vec<(String, String)> = q.iter().map(|(k, v)| (enc(k), enc(v))).collect();
    parts.sort();
    parts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

fn mac(key: &[u8], data: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
}

/// `YYYYMMDD'T'HHMMSS'Z'` of a time.
fn amz_date(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// The `X-Amz-Date` and `Authorization` headers of a request.
fn sign(
    s: &Signer<'_>,
    method: &Method,
    host: &str,
    path: &str,
    query: &str,
    payload: &[u8],
    now: SystemTime,
) -> Vec<(HeaderName, HeaderValue)> {
    signature_headers(
        s,
        method,
        host,
        path,
        query,
        payload,
        &amz_date(now),
        REGION,
        SERVICE,
    )
}

#[allow(clippy::too_many_arguments)]
fn signature_headers(
    s: &Signer<'_>,
    method: &Method,
    host: &str,
    path: &str,
    query: &str,
    payload: &[u8],
    date: &str,
    region: &str,
    service: &str,
) -> Vec<(HeaderName, HeaderValue)> {
    let day = &date[..8];
    let canonical = format!(
        "{method}\n{path}\n{query}\nhost:{host}\nx-amz-date:{date}\n\nhost;x-amz-date\n{}",
        sha256_hex(payload)
    );
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k = mac(format!("AWS4{}", s.secret).as_bytes(), day);
    let k = mac(k.as_ref(), region);
    let k = mac(k.as_ref(), service);
    let k = mac(k.as_ref(), "aws4_request");
    let signature = hex(mac(k.as_ref(), &to_sign).as_ref());
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-date, Signature={signature}",
        s.key_id
    );
    let mut auth = HeaderValue::try_from(auth).unwrap_or_else(|_| HeaderValue::from_static(""));
    auth.set_sensitive(true);
    vec![
        (
            HeaderName::from_static("x-amz-date"),
            HeaderValue::try_from(date).unwrap_or_else(|_| HeaderValue::from_static("")),
        ),
        (http::header::AUTHORIZATION, auth),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS's Signature Version 4 test suite, case `get-vanilla`.
    #[test]
    fn signatures_match_aws_test_suite() {
        let s = Signer {
            key_id: "AKIDEXAMPLE",
            secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        };
        let h = signature_headers(
            &s,
            &Method::GET,
            "example.amazonaws.com",
            "/",
            "",
            b"",
            "20150830T123600Z",
            "us-east-1",
            "service",
        );
        let auth = h[1].1.to_str().unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn dates_and_xml() {
        assert_eq!(
            amz_date(UNIX_EPOCH + Duration::from_secs(1_440_938_160)),
            "20150830T123600Z"
        );
        assert_eq!(
            amz_date(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "20000229T000000Z"
        );
        let x = "<A><Value>&quot;a&quot;</Value><Value>\"b\"</Value></A>";
        assert_eq!(element(x, "Value"), ["\"a\"", "\"b\""]);
        assert_eq!(
            canonical_query(&[("type", "TXT"), ("name", "a.b.")]),
            "name=a.b.&type=TXT"
        );
        assert_eq!(escape("\"v\""), "&quot;v&quot;");
    }
}
