//! DNS-01 records published through a DNS provider's API by the gateway
//! itself (`acme.dns_provider`). The credentials file is read for every
//! call and never logged or put in an error.
//!
//! Every provider follows the same contract: `present` publishes the TXT
//! value at the name and leaves other values of that name alone (a
//! certificate for `example.com` and `*.example.com` needs two at once);
//! publishing a value that is already there is not an error; `cleanup`
//! removes only that value. Calls are serialized in the process, so the
//! read-modify-write of providers that store a name's values as one set
//! never races with itself.

mod acme_dns;
mod cloudflare;
mod hostinger;
mod http;
mod records;
mod rfc2136;
mod route53;
mod rrsets;

use ployrix_gateway_config::{DnsProvider, DnsProviderKind};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One change (lookups, writes, waits for the provider) at most, so a
/// hung provider cannot hold the lock for long.
const RUN_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// The record's name in lower case without the trailing dot (DNS is
/// case-insensitive), if it is a host name a challenge can have: labels of
/// 1 to 63 letters, digits, `-` or `_`, 253 bytes at most. Anything else
/// (an empty label, `@`, which providers read as the zone apex) is refused
/// before a provider is called.
fn lower(fqdn: &str) -> Result<String, String> {
    let name = fqdn.strip_suffix('.').unwrap_or(fqdn).to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if ok {
        Ok(name)
    } else {
        Err(format!(
            "{fqdn:?} is not a DNS name a challenge record can have"
        ))
    }
}

async fn limited<T>(
    p: &DnsProvider,
    f: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(RUN_LIMIT, f).await.map_err(|_| {
        format!(
            "{}: the DNS change took more than {} s",
            p.provider.label(),
            RUN_LIMIT.as_secs()
        )
    })?
}

/// Publishes the TXT record `fqdn` (with the trailing dot) = `value`.
pub async fn present(p: &DnsProvider, fqdn: &str, value: &str) -> Result<(), String> {
    let name = lower(fqdn)?;
    if p.provider == DnsProviderKind::Route53 {
        // Only the change itself is serialized, not the wait for it.
        let change = {
            let _one = LOCK.lock().await;
            let secret = secret(p).await?;
            limited(
                p,
                route53::change_for(p, &secret, &name, value, Op::Present),
            )
            .await?
        };
        return match change {
            Some(c) => route53::wait_in_sync(p, &secret(p).await?, &c).await,
            None => Ok(()),
        };
    }
    let _one = LOCK.lock().await;
    limited(p, run(p, &name, value, Op::Present)).await
}

/// Removes the TXT record `fqdn` = `value` (others of the same name stay).
pub async fn cleanup(p: &DnsProvider, fqdn: &str, value: &str) -> Result<(), String> {
    let name = lower(fqdn)?;
    let _one = LOCK.lock().await;
    limited(p, run(p, &name, value, Op::Cleanup)).await
}

/// The parsers and name helpers, for the fuzz targets only.
#[doc(hidden)]
pub mod fuzzing {
    /// `element()` of Route 53's XML answers.
    pub fn route53_elements(xml: &str, tag: &str) -> Vec<String> {
        super::route53::element(xml, tag)
    }
    /// What Route 53 reads back from a value the gateway escaped.
    pub fn route53_round_trip(v: &str) -> String {
        super::route53::unescape(&super::route53::escape(v))
    }
    /// The name as the providers get it, if it is one.
    pub fn name(fqdn: &str) -> Option<String> {
        super::lower(fqdn).ok()
    }
    /// Zone candidates of a name (no configured zone).
    pub fn zones(name: &str) -> Vec<String> {
        let p = ployrix_gateway_config::DnsProvider {
            zone: None,
            ..serde_json::from_value(serde_json::json!({
                "provider": "digitalocean", "api_token_file": "/x"
            }))
            .expect("a minimal provider")
        };
        super::candidates(&p, name).unwrap_or_default()
    }
    pub fn relative(name: &str, zone: &str) -> String {
        super::relative(name, zone)
    }
    pub fn enc(s: &str) -> String {
        super::enc(s)
    }
    /// An answer to a DNS UPDATE; one nobody signed is never a yes.
    pub fn update_answer(msg: &[u8]) {
        super::rfc2136::fuzz(msg);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Present,
    Cleanup,
}

/// `name`: lower case, without the trailing dot.
async fn run(p: &DnsProvider, name: &str, value: &str, op: Op) -> Result<(), String> {
    match p.provider {
        DnsProviderKind::Cloudflare => match op {
            Op::Present => cloudflare::present(p, name, value).await,
            Op::Cleanup => cloudflare::cleanup(p, name, value).await,
        },
        DnsProviderKind::Digitalocean
        | DnsProviderKind::Vultr
        | DnsProviderKind::Linode
        | DnsProviderKind::Porkbun => records::run(p, &secret(p).await?, name, value, op).await,
        DnsProviderKind::Desec | DnsProviderKind::Gandi | DnsProviderKind::Hetzner => {
            rrsets::run(p, &secret(p).await?, name, value, op).await
        }
        DnsProviderKind::Hostinger => hostinger::run(p, &secret(p).await?, name, value, op).await,
        DnsProviderKind::Route53 => route53::change_for(p, &secret(p).await?, name, value, op)
            .await
            .map(drop),
        DnsProviderKind::Rfc2136 => rfc2136::run(p, name, value, op).await,
        DnsProviderKind::AcmeDns => acme_dns::run(p, name, value, op).await,
    }
}

/// The credentials file, trimmed; refused when empty. Read as a
/// credential file ([`crate::tls::read_credential_file`]) and wiped when
/// dropped.
async fn secret(p: &DnsProvider) -> Result<zeroize::Zeroizing<String>, String> {
    let s = crate::tls::read_credential_file_async(&p.api_token_file)
        .await
        .map_err(|e| format!("DNS provider token file: {e}"))?;
    let t = s.trim();
    if t.is_empty() {
        return Err("the DNS provider token file is empty".into());
    }
    if t.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err("the DNS provider token file holds characters a token cannot have".into());
    }
    Ok(zeroize::Zeroizing::new(t.to_owned()))
}

/// `ID:SECRET` from a credentials file.
fn pair<'a>(p: &DnsProvider, s: &'a str) -> Result<(&'a str, &'a str), String> {
    match s.split_once(':') {
        Some((a, b)) if !a.is_empty() && !b.is_empty() => Ok((a, b)),
        _ => Err(format!(
            "the {} credentials file must hold ID:SECRET",
            p.provider.label()
        )),
    }
}

/// The zones that may hold `name`, longest first: the configured zone, or
/// every suffix of two labels or more that is not an underscore label.
fn candidates(p: &DnsProvider, name: &str) -> Result<Vec<String>, String> {
    if let Some(z) = &p.zone {
        if name == z || name.ends_with(&format!(".{z}")) {
            return Ok(vec![z.clone()]);
        }
        return Err(format!(
            "{name} is not in the configured zone {z} (acme.dns_provider.zone)"
        ));
    }
    let labels: Vec<&str> = name.split('.').collect();
    Ok((0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .filter(|c| !c.starts_with('_'))
        .collect())
}

fn no_zone(p: &DnsProvider, name: &str) -> String {
    format!(
        "no {} zone of this account holds {name} (check the token's access, or set acme.dns_provider.zone)",
        p.provider.label()
    )
}

/// `name` relative to `zone`; `@` for the apex.
fn relative(name: &str, zone: &str) -> String {
    if name == zone {
        return "@".into();
    }
    name.strip_suffix(zone)
        .and_then(|r| r.strip_suffix('.'))
        .unwrap_or(name)
        .to_owned()
}

/// Percent-encodes everything but the unreserved characters of RFC 3986
/// (as SigV4 wants them).
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A record id from an API answer (string or number), when it is plain.
fn id_of(v: &serde_json::Value) -> Option<String> {
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(s)
}

/// A TXT value as stored by providers that keep the quotes.
fn quoted(v: &str) -> String {
    format!("\"{v}\"")
}

fn unquoted(v: &str) -> &str {
    v.trim().trim_matches('"')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file larger than a credential file may be.
    fn oversized(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("pgw-{tag}-{}", std::process::id()));
        std::fs::write(&p, vec![b'a'; 2 * crate::tls::MAX_CREDENTIAL_FILE as usize])
            .expect("write");
        p
    }

    #[test]
    fn a_token_file_is_read_as_a_credential_file() {
        let big = oversized("dns-token");
        let p = DnsProvider {
            provider: DnsProviderKind::Gandi,
            api_token_file: big.clone(),
            zone_id: None,
            zone: None,
            server: None,
            api_url: None,
            propagation_seconds: 0,
            propagation_check: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let err = rt.block_on(secret(&p)).expect_err("refused");
        assert!(err.contains("larger than 65536 bytes"), "{err}");
        // Not a regular file: refused, not read.
        let dir = DnsProvider {
            api_token_file: std::env::temp_dir(),
            ..p.clone()
        };
        let err = rt.block_on(secret(&dir)).expect_err("refused");
        assert!(err.contains("not a regular file"), "{err}");
        // Cloudflare reads the file itself.
        let cf = DnsProvider {
            provider: DnsProviderKind::Cloudflare,
            ..p
        };
        let err = rt
            .block_on(present(&cf, "_acme-challenge.a.example.com.", "v"))
            .expect_err("refused");
        assert!(err.contains("larger than 65536 bytes"), "{err}");
        let _ = std::fs::remove_file(big);
    }

    #[test]
    fn zones_and_relative_names() {
        let p = DnsProvider {
            provider: DnsProviderKind::Gandi,
            api_token_file: "/t".into(),
            zone_id: None,
            zone: None,
            server: None,
            api_url: None,
            propagation_seconds: 0,
            propagation_check: None,
        };
        assert_eq!(
            candidates(&p, "_acme-challenge.a.example.com").unwrap(),
            ["a.example.com", "example.com"]
        );
        let fixed = DnsProvider {
            zone: Some("example.com".into()),
            ..p.clone()
        };
        assert_eq!(
            candidates(&fixed, "_acme-challenge.example.com").unwrap(),
            ["example.com"]
        );
        assert!(candidates(&fixed, "_acme-challenge.other.org").is_err());
        assert!(candidates(&fixed, "_acme-challenge.badexample.com").is_err());
        assert_eq!(
            relative("_acme-challenge.a.example.com", "example.com"),
            "_acme-challenge.a"
        );
        assert_eq!(relative("example.com", "example.com"), "@");
        assert_eq!(enc("a b/c"), "a%20b%2Fc");
        assert_eq!(id_of(&serde_json::json!(42)).as_deref(), Some("42"));
        assert_eq!(id_of(&serde_json::json!("../x")), None);
        assert!(pair(&p, "a:b").is_ok());
        assert!(pair(&p, "ab").is_err() && pair(&p, ":b").is_err());
    }
}

#[cfg(test)]
mod fakes;
