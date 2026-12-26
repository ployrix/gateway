//! acme-dns: a small name server for challenge records only. The names of
//! certificates lead to it with one CNAME each, so any provider will do
//! for them, without an API.
//!
//! It keeps the two newest values of a registration and takes none away.

use super::Op;
use super::http::{Http, secret_header};
use http::Method;
use ployrix_gateway_config::{DnsProvider, DnsProviderKind};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// What `POST /register` answers.
#[derive(Deserialize)]
struct Registration {
    #[serde(deserialize_with = "wiped")]
    username: Zeroizing<String>,
    #[serde(deserialize_with = "wiped")]
    password: Zeroizing<String>,
    subdomain: String,
}

fn wiped<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// Values of orders that are not finished, by registration: a third one
/// would push the first out.
static PENDING: Mutex<Vec<(String, String, Instant)>> = Mutex::new(Vec::new());
/// Longer than an order may take.
const FORGET: Duration = Duration::from_secs(900);

/// The registration for `name`: that of its domain, or the only one.
fn registration(text: &str, name: &str) -> Result<Registration, String> {
    const FORM: &str = "the acme-dns file must hold what POST /register answered, or an object of such answers by domain";
    let domain = name.strip_prefix("_acme-challenge.").unwrap_or(name);
    let r: Registration = match serde_json::from_str(text) {
        Ok(only) => only,
        Err(_) => {
            let all: HashMap<String, Registration> =
                serde_json::from_str(text).map_err(|_| FORM.to_owned())?;
            all.into_iter()
                .find(|(d, _)| d.trim_end_matches('.').eq_ignore_ascii_case(domain))
                .ok_or_else(|| format!("the acme-dns file has no registration for {domain}"))?
                .1
        }
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if r.subdomain.is_empty() || r.subdomain.len() > 63 || !r.subdomain.bytes().all(plain) {
        return Err(FORM.into());
    }
    Ok(r)
}

/// `name`: lower case, without the trailing dot.
pub(super) async fn run(p: &DnsProvider, name: &str, value: &str, op: Op) -> Result<(), String> {
    let text = crate::tls::read_credential_file_async(&p.api_token_file)
        .await
        .map_err(|e| format!("acme-dns file: {e}"))?;
    let r = registration(&text, name)?;
    if !hold(&r.subdomain, value, op, Instant::now()) {
        return Err(format!(
            "acme-dns keeps two values for a registration, and two are in use: give {name} a registration of its own"
        ));
    }
    if op == Op::Cleanup {
        return Ok(());
    }
    let sent = publish(p, &r, value).await;
    if sent.is_err() {
        hold(&r.subdomain, value, Op::Cleanup, Instant::now());
    }
    sent
}

async fn publish(p: &DnsProvider, r: &Registration, value: &str) -> Result<(), String> {
    let http = Http::new(
        DnsProviderKind::AcmeDns.label(),
        p.api_url
            .as_deref()
            .ok_or("acme.dns_provider.api_url is missing")?,
        vec![
            secret_header("x-api-user", &r.username)?,
            secret_header("x-api-key", &r.password)?,
        ],
    )?;
    let body = json!({"subdomain": r.subdomain, "txt": value});
    let answer = http
        .expect(Method::POST, "/update", Some(&body), &[])
        .await?;
    if answer["txt"] == value {
        Ok(())
    } else {
        Err("acme-dns did not say that it took the value".into())
    }
}

/// Notes a value as in use, or no longer; whether there was room for it.
fn hold(subdomain: &str, value: &str, op: Op, now: Instant) -> bool {
    let mut all = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|(s, v, since)| {
        now.saturating_duration_since(*since) < FORGET && !(s == subdomain && v == value)
    });
    if op == Op::Cleanup {
        return true;
    }
    let room = all.iter().filter(|(s, ..)| s == subdomain).count() < 2;
    if room {
        all.push((subdomain.to_owned(), value.to_owned(), now));
    }
    room
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn a_name_gets_the_registration_of_its_domain() {
        let one = |s: &str| json!({"username": "u", "password": "p", "fulldomain": "x", "subdomain": s, "allowfrom": []});
        let all = json!({"example.com": one("first"), "Shop.example.com": one("second")});
        let get = |text: &Value, name: &str| registration(&text.to_string(), name);
        let of = |name: &str| get(&all, name).map(|r| r.subdomain);
        assert_eq!(of("_acme-challenge.example.com").as_deref(), Ok("first"));
        assert_eq!(
            of("_acme-challenge.shop.example.com").as_deref(),
            Ok("second")
        );
        let e = of("_acme-challenge.other.org").unwrap_err();
        assert!(e.contains("no registration for other.org"), "{e}");
        assert_eq!(
            get(&one("only"), "_acme-challenge.any.org")
                .unwrap()
                .subdomain,
            "only"
        );
        for bad in [
            json!([]),
            json!({"example.com": {"username": "u"}}),
            one("../x"),
            one(""),
        ] {
            assert!(get(&bad, "_acme-challenge.example.com").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_third_value_does_not_push_out_the_first() {
        let t = Instant::now();
        let hold = |v: &str, op, t| hold("room-test", v, op, t);
        assert!(hold("a", Op::Present, t));
        assert!(hold("b", Op::Present, t));
        assert!(hold("b", Op::Present, t), "the same again");
        assert!(!hold("c", Op::Present, t));
        assert!(hold("a", Op::Cleanup, t));
        assert!(hold("c", Op::Present, t));
        assert!(hold("d", Op::Present, t + FORGET), "orders end");
    }
}
