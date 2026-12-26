//! Certificates obtained and renewed from an ACME CA with HTTP-01,
//! TLS-ALPN-01 or DNS-01.
//!
//! The issuance task runs on the control path: it never holds the control
//! lock while talking to the CA, and it installs a new certificate store
//! only through [`crate::control::Gateway::reload_acme`]. Requests see ACME
//! only as the challenge responses in [`Challenges`].
//!
//! Files under `storage_dir` (directory mode 0700, files 0600):
//! `account.json` (the account key and the directory it belongs to) and
//! `certs/<name>/{cert.pem,key.pem,hosts}`. A certificate is used only if
//! `hosts` lists exactly the configured names and the key matches.

#[cfg(feature = "acme")]
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
#[cfg(feature = "acme")]
use ployrix_gateway_config::AcmeCertificate;
#[cfg(feature = "acme")]
use ployrix_gateway_config::Certificate;
#[cfg(feature = "acme")]
use ployrix_gateway_config::{Acme, AcmeChallenge, DnsHook};
#[cfg(feature = "acme")]
use rustls::sign::CertifiedKey;
#[cfg(feature = "acme")]
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashMap;
#[cfg(feature = "acme")]
use std::io::Write;
#[cfg(feature = "acme")]
use std::path::{Path, PathBuf};
#[cfg(feature = "acme")]
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(feature = "acme")]
use std::time::{Duration, SystemTime};

/// Pending challenges at once; further orders wait for a later pass.
pub const MAX_CHALLENGES: usize = 1_024;
/// Delay after the first failure of a certificate, doubled per failure
/// (5, 10, 20, 40 min: under Let's Encrypt's 5 failed validations per
/// name and hour).
#[cfg(feature = "acme")]
pub const FIRST_RETRY: Duration = Duration::from_secs(300);
#[cfg(feature = "acme")]
pub const MAX_RETRY: Duration = Duration::from_secs(24 * 3600);
/// Longest sleep of the issuance task between passes.
#[cfg(feature = "acme")]
pub const MAX_SLEEP: Duration = Duration::from_secs(12 * 3600);

pub const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// What validates the orders under way.
#[derive(Debug, Default)]
pub struct Challenges {
    /// HTTP-01 key authorizations by token, served on `http` listeners,
    /// each with the host name its order is for.
    http: Mutex<HashMap<Box<str>, Pending>>,
    /// TLS-ALPN-01 certificates by host name (lower case).
    #[cfg(feature = "acme")]
    tls: Mutex<HashMap<Box<str>, Arc<CertifiedKey>>>,
}

/// A pending challenge's key authorization and its order's host name.
#[derive(Debug)]
struct Pending {
    key_auth: Box<str>,
    host: Box<str>,
}

impl Challenges {
    pub fn get(&self, token: &str) -> Option<Box<str>> {
        let m = self.http.lock().ok()?;
        m.get(token).map(|c| c.key_auth.clone())
    }

    /// The key authorization of `token` if its order is for `host`: what
    /// another node gets when it passes a challenge on, so an answer
    /// never serves a host name the order was not placed for.
    pub fn get_for_host(&self, token: &str, host: &str) -> Option<Box<str>> {
        self.http
            .lock()
            .ok()?
            .get(token)
            .filter(|c| c.host.eq_ignore_ascii_case(host))
            .map(|c| c.key_auth.clone())
    }

    #[cfg(feature = "acme")]
    fn insert(&self, token: &str, key_auth: &str, host: &str) -> bool {
        let Ok(mut m) = self.http.lock() else {
            return false;
        };
        if m.len() >= MAX_CHALLENGES {
            return false;
        }
        m.insert(
            token.into(),
            Pending {
                key_auth: key_auth.into(),
                host: host.into(),
            },
        );
        true
    }

    #[cfg(feature = "acme")]
    fn remove(&self, token: &str) {
        if let Ok(mut m) = self.http.lock() {
            m.remove(token);
        }
    }

    /// The certificate that answers a validation of `host` (lower case).
    #[cfg(feature = "acme")]
    pub(crate) fn tls(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        self.tls.lock().ok()?.get(host).cloned()
    }

    #[cfg(feature = "acme")]
    fn insert_tls(&self, host: &str, answer: Arc<CertifiedKey>) -> bool {
        let Ok(mut m) = self.tls.lock() else {
            return false;
        };
        if m.len() >= MAX_CHALLENGES {
            return false;
        }
        m.insert(host.into(), answer);
        true
    }

    /// Takes `answer` back, not what a later order put in its place.
    #[cfg(feature = "acme")]
    fn remove_tls(&self, host: &str, answer: &Arc<CertifiedKey>) {
        if let Ok(mut m) = self.tls.lock()
            && m.get(host).is_some_and(|held| Arc::ptr_eq(held, answer))
        {
            m.remove(host);
        }
    }

    pub fn len(&self) -> usize {
        let http = self.http.lock().map_or(0, |m| m.len());
        #[cfg(feature = "acme")]
        let http = http + self.tls.lock().map_or(0, |m| m.len());
        http
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What the status endpoint reports for one managed certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AcmeStatus {
    pub name: String,
    pub hosts: Vec<String>,
    /// `valid`, `pending` (not obtained yet), `reorder_pending` (the stored
    /// certificate came from another ACME directory than the configured
    /// one; it is served until the new one is issued) or `failing`.
    pub state: &'static str,
    /// The ACME directory the stored certificate was issued by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_unix: Option<u64>,
}

#[cfg(feature = "acme")]
pub fn cert_dir(acme: &Acme, name: &str) -> PathBuf {
    acme.storage_dir.join("certs").join(name)
}

#[cfg(feature = "acme")]
fn sorted_hosts(c: &AcmeCertificate) -> Vec<String> {
    let mut h = c.hosts.clone();
    h.sort();
    h.dedup();
    h
}

/// The certificate entry for a stored certificate whose host list matches
/// the configuration, or `None`.
#[cfg(feature = "acme")]
pub fn stored(acme: &Acme, c: &AcmeCertificate) -> Option<Certificate> {
    let dir = cert_dir(acme, &c.name);
    let hosts = std::fs::read_to_string(dir.join("hosts")).ok()?;
    let listed: Vec<&str> = hosts.lines().filter(|l| !l.is_empty()).collect();
    if listed != sorted_hosts(c) {
        return None;
    }
    Some(Certificate {
        name: c.name.clone(),
        hosts: c.hosts.clone(),
        cert_path: dir.join("cert.pem"),
        key_path: dir.join("key.pem"),
        default: false,
    })
}

/// File beside a stored certificate naming the ACME directory URL it was
/// issued by.
#[cfg(feature = "acme")]
const DIRECTORY_FILE: &str = "directory";

/// The ACME directory the stored certificate for `c` was issued by, or
/// `None` when none is stored or its directory is not known.
///
/// A certificate stored by an earlier build has no directory file.
/// [`record_directory`] writes the configured directory for it when its
/// chain is from a CA the gateway trusts, so an upgrade does not reorder
/// every production certificate at once (that would run into the CA's rate
/// limits). Until then, and for good when the chain is not trusted (a
/// staging certificate), its directory is not known.
#[cfg(feature = "acme")]
pub fn issued_by(acme: &Acme, c: &AcmeCertificate) -> Option<String> {
    stored(acme, c)?;
    let recorded = std::fs::read_to_string(cert_dir(acme, &c.name).join(DIRECTORY_FILE)).ok()?;
    Some(recorded.trim_end().to_owned())
}

/// [`issued_by`] as status, logs and diagnostics show it: without user
/// information in the URL.
#[cfg(feature = "acme")]
pub fn issued_by_shown(acme: &Acme, c: &AcmeCertificate) -> Option<String> {
    issued_by(acme, c).map(|d| ployrix_gateway_config::url_without_userinfo(&d).into_owned())
}

/// Whether two ACME directory URLs name the same directory: the scheme and
/// the host are compared without regard to case, and one trailing `/` is
/// ignored. The path is compared as it is.
#[cfg(feature = "acme")]
pub fn same_directory(a: &str, b: &str) -> bool {
    normalized_directory(a) == normalized_directory(b)
}

#[cfg(feature = "acme")]
fn normalized_directory(url: &str) -> String {
    let url = url.trim();
    let url = url.strip_suffix('/').unwrap_or(url);
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    format!(
        "{}://{}{tail}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    )
}

/// Whether the stored certificate for `c` came from another ACME directory
/// than the configured one (for example staging before production), or
/// from a directory that is not known (stored by an earlier build and not
/// from a trusted CA, see [`record_directory`]): it is then due for a new
/// order at once, on the renewal path with its back-off, and served until
/// that is issued.
#[cfg(feature = "acme")]
pub fn from_another_directory(acme: &Acme, c: &AcmeCertificate) -> bool {
    stored(acme, c).is_some()
        && issued_by(acme, c).is_none_or(|d| !same_directory(&d, &acme.directory_url))
}

/// Records the configured directory for a stored certificate written by an
/// earlier build (no directory file), so a later change of
/// `acme.directory_url` orders it again; only when its chain is valid now
/// for every host and from a CA the gateway trusts (the system's roots and
/// `acme.ca_bundle`). A staging or self-signed certificate is left without
/// the file, so [`from_another_directory`] orders it again. Returns whether
/// it wrote; does nothing for a certificate that has the file or none.
#[cfg(feature = "acme")]
pub fn record_directory(
    acme: &Acme,
    c: &AcmeCertificate,
    provider: &std::sync::Arc<rustls::crypto::CryptoProvider>,
    now: SystemTime,
) -> Result<bool, String> {
    // The same lock as a store: an issuance or import writing this
    // certificate meanwhile never gets the old chain's verdict recorded.
    let _one = storing();
    let Some(entry) = stored(acme, c) else {
        return Ok(false);
    };
    let path = cert_dir(acme, &c.name).join(DIRECTORY_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(false),
    }
    let chain = std::fs::read(&entry.cert_path)
        .map_err(|e| format!("read {}: {e}", entry.cert_path.display()))?;
    let trust = trusted_roots(acme, provider)?;
    if !c
        .hosts
        .iter()
        .all(|h| issued_by_a_trusted_ca(&trust, &chain, h, now))
    {
        return Ok(false);
    }
    write_private(&path, (acme.directory_url.clone() + "\n").as_bytes())?;
    Ok(true)
}

/// Serializes writes of stored certificates: issuance, imports and
/// [`record_directory`] take it, so a key never lands beside another
/// chain and a directory is never recorded for a chain being replaced.
#[cfg(feature = "acme")]
fn storing() -> std::sync::MutexGuard<'static, ()> {
    static STORING: Mutex<()> = Mutex::new(());
    STORING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What to serve for `c`: the stored certificate when its host list
/// matches the configuration. After a host change, until the replacement
/// is stored (or while its order fails), the previous certificate is served
/// for the configured names it was issued for, never for a name it does not
/// list, so adding a name does not take TLS away from the others.
#[cfg(feature = "acme")]
pub fn serving(acme: &Acme, c: &AcmeCertificate) -> Option<Certificate> {
    if let Some(entry) = stored(acme, c) {
        return Some(entry);
    }
    let dir = cert_dir(acme, &c.name);
    let hosts = std::fs::read_to_string(dir.join("hosts")).ok()?;
    let listed: std::collections::HashSet<&str> = hosts.lines().filter(|l| !l.is_empty()).collect();
    let kept: Vec<String> = c
        .hosts
        .iter()
        .filter(|h| listed.contains(h.as_str()))
        .cloned()
        .collect();
    if kept.is_empty() {
        return None;
    }
    Some(Certificate {
        name: c.name.clone(),
        hosts: kept,
        cert_path: dir.join("cert.pem"),
        key_path: dir.join("key.pem"),
        default: false,
    })
}

/// Start and end of validity of the first certificate in a PEM chain.
#[cfg(feature = "acme")]
fn validity(cert_pem: &[u8]) -> Option<(SystemTime, SystemTime)> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let der = CertificateDer::pem_slice_iter(cert_pem).next()?.ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    let at = |t: i64| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(t).ok()?));
    Some((
        at(cert.validity().not_before.timestamp())?,
        at(cert.validity().not_after.timestamp())?,
    ))
}

/// Expiry of the first certificate in a PEM chain.
#[cfg(feature = "acme")]
pub fn not_after(cert_pem: &[u8]) -> Option<SystemTime> {
    validity(cert_pem).map(|v| v.1)
}

/// When the certificate should be (re)issued: `None` means now. Each
/// certificate renews up to a day earlier than `renew_before_days` by an
/// offset taken from its name, so certificates issued together (a restore,
/// a first start) do not all renew in the same minute. The offset is
/// stable across restarts. A certificate whose lifetime is shorter than
/// twice that window (a short-lived profile, a private CA issuing for a day)
/// renews at half its lifetime instead, not on every pass. A certificate
/// from another ACME directory than the configured one is due now.
#[cfg(feature = "acme")]
pub fn renew_at(acme: &Acme, c: &AcmeCertificate) -> Option<SystemTime> {
    let entry = stored(acme, c)?;
    if from_another_directory(acme, c) {
        return None;
    }
    let pem = std::fs::read(&entry.cert_path).ok()?;
    let (start, end) = validity(&pem)?;
    let window =
        Duration::from_secs(u64::from(acme.renew_before_days) * 86_400 + jitter_seconds(&c.name));
    let half_life = end.duration_since(start).unwrap_or(Duration::ZERO) / 2;
    end.checked_sub(window.min(half_life))
}

/// Seconds in `0..86_400` from `name` (FNV-1a).
#[cfg(feature = "acme")]
pub fn jitter_seconds(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h % 86_400
}

#[cfg(feature = "acme")]
#[derive(serde::Serialize, Deserialize)]
struct StoredAccount {
    directory_url: String,
    credentials: AccountCredentials,
}

/// Loads the account for `acme.directory_url` from storage or registers a
/// new one and stores it.
#[cfg(feature = "acme")]
pub async fn account(acme: &Acme) -> Result<Account, String> {
    let builder = || match &acme.ca_bundle {
        Some(p) => bundle_client(p),
        None => Account::builder().map_err(|e| e.to_string()),
    };
    let path = acme.storage_dir.join("account.json");
    // The account key: the file's bytes are wiped once parsed.
    if let Ok(raw) = std::fs::read(&path).map(zeroize::Zeroizing::new)
        && let Ok(saved) = serde_json::from_slice::<StoredAccount>(&raw)
        && same_directory(&saved.directory_url, &acme.directory_url)
    {
        return builder()
            .map_err(|e| format!("ACME client: {e}"))?
            .from_credentials(saved.credentials)
            .await
            .map_err(|e| format!("ACME account: {e}"));
    }
    let contact: Vec<&str> = acme.contact.iter().map(String::as_str).collect();
    let (account, credentials) = builder()
        .map_err(|e| format!("ACME client: {e}"))?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: acme.agree_to_terms,
                only_return_existing: false,
            },
            acme.directory_url.clone(),
            None,
        )
        .await
        .map_err(|e| format!("ACME account registration: {e}"))?;
    let saved = StoredAccount {
        directory_url: acme.directory_url.clone(),
        credentials,
    };
    let json = zeroize::Zeroizing::new(serde_json::to_vec(&saved).map_err(|e| e.to_string())?);
    private_dir(&acme.storage_dir)?;
    write_private(&path, &json)?;
    tracing::info!(
        directory = %ployrix_gateway_config::url_without_userinfo(&acme.directory_url),
        "ACME account registered"
    );
    Ok(account)
}

/// Every certificate of `ca_bundle` (a PEM file, read as certificate files
/// are: a regular file of bounded size), as the roots the ACME client
/// trusts for the directory instead of the system's. A bundle without a
/// certificate is refused.
#[cfg(feature = "acme")]
fn bundle_roots(path: &Path) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for der in bundle_certificates(path)? {
        roots
            .add(der)
            .map_err(|e| format!("ca_bundle {}: {e}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!(
            "ca_bundle {}: holds no certificate",
            path.display()
        ));
    }
    Ok(roots)
}

#[cfg(feature = "acme")]
fn bundle_certificates(
    path: &Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let fail = |e: &dyn std::fmt::Display| format!("ca_bundle {}: {e}", path.display());
    let (pem, _) = crate::tls::read_pem_file(path, false).map_err(|e| fail(&e))?;
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|e| fail(&e))
}

/// An ACME client whose HTTPS connections trust the roots of `ca_bundle`
/// (all of them) and nothing else.
#[cfg(feature = "acme")]
fn bundle_client(path: &Path) -> Result<instant_acme::AccountBuilder, String> {
    let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(bundle_roots(path)?)
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build::<_, instant_acme::BodyWrapper<bytes::Bytes>>(connector);
    Ok(Account::builder_with_http(Box::new(client)))
}

/// The longest an order's challenges and download take; the gateway's
/// own limit on an order (600 s) leaves the rest for cleaning up.
#[cfg(feature = "acme")]
pub const ORDER_WORK_LIMIT: Duration = Duration::from_secs(540);

/// Orders, validates and stores one certificate. Challenge tokens are
/// removed again whatever the outcome.
#[cfg(feature = "acme")]
pub async fn issue(
    acme: &Acme,
    account: &Account,
    c: &AcmeCertificate,
    challenges: &Challenges,
) -> Result<(), String> {
    let hosts = sorted_hosts(c);
    let ids: Vec<Identifier> = hosts.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(|e| format!("new order: {e}"))?;
    let mut tokens = Vec::new();
    let mut answers: Vec<(String, Arc<CertifiedKey>)> = Vec::new();
    let mut records: Vec<(String, String)> = Vec::new();
    // Bounded here, below the caller's order limit, so the challenges and
    // the published records are always cleaned up below.
    let result = tokio::time::timeout(ORDER_WORK_LIMIT, async {
        match c.challenge {
            AcmeChallenge::Http01 => {
                let mut authorizations = order.authorizations();
                while let Some(a) = authorizations.next().await {
                    let mut a = a.map_err(|e| format!("authorization: {e}"))?;
                    if !pending(a.status)? {
                        continue;
                    }
                    let mut ch = a
                        .challenge(ChallengeType::Http01)
                        .ok_or("the CA offers no HTTP-01 challenge")?;
                    let token = ch.token.clone();
                    let Identifier::Dns(name) = ch.identifier().identifier else {
                        return Err("not a DNS identifier".into());
                    };
                    if !challenges.insert(&token, ch.key_authorization().as_str(), name) {
                        return Err("too many pending challenges".into());
                    }
                    tokens.push(token);
                    ch.set_ready()
                        .await
                        .map_err(|e| format!("challenge: {e}"))?;
                }
            }
            AcmeChallenge::TlsAlpn01 => {
                let mut authorizations = order.authorizations();
                while let Some(a) = authorizations.next().await {
                    let mut a = a.map_err(|e| format!("authorization: {e}"))?;
                    if !pending(a.status)? {
                        continue;
                    }
                    let mut ch = a
                        .challenge(ChallengeType::TlsAlpn01)
                        .ok_or("the CA offers no TLS-ALPN-01 challenge")?;
                    let Identifier::Dns(name) = ch.identifier().identifier else {
                        return Err("not a DNS identifier".into());
                    };
                    let host = name.to_ascii_lowercase();
                    let answer =
                        crate::tls_alpn::answer(&host, ch.key_authorization().digest().as_ref())
                            .map_err(|e| format!("challenge certificate: {e}"))?;
                    if !challenges.insert_tls(&host, answer.clone()) {
                        return Err("too many pending challenges".into());
                    }
                    answers.push((host, answer));
                    ch.set_ready()
                        .await
                        .map_err(|e| format!("challenge: {e}"))?;
                }
            }
            AcmeChallenge::Dns01 => {
                let publisher = Publisher::of(acme).ok_or("no dns_hook or dns_provider")?;
                let mut follow = true;
                // Publish every record, wait once, then ask for validation.
                let mut authorizations = order.authorizations();
                while let Some(a) = authorizations.next().await {
                    let mut a = a.map_err(|e| format!("authorization: {e}"))?;
                    if !pending(a.status)? {
                        continue;
                    }
                    let ch = a
                        .challenge(ChallengeType::Dns01)
                        .ok_or("the CA offers no DNS-01 challenge")?;
                    let Identifier::Dns(name) = ch.identifier().identifier else {
                        return Err("not a DNS identifier".into());
                    };
                    let fqdn = format!("_acme-challenge.{name}.");
                    let at = publisher.record_name(fqdn, &mut follow).await?;
                    let value = ch.key_authorization().dns_value();
                    // Before: it may be there though the answer was lost.
                    records.push((at.clone(), value.clone()));
                    publisher.present(&at, &value).await?;
                }
                let (seconds, check) = publisher.propagation();
                let wait = Duration::from_secs(seconds.into());
                match check {
                    #[cfg(feature = "dns-check")]
                    Some(check) => crate::dns_check::wait_visible(&records, check, wait).await?,
                    // Refused when the document is applied.
                    #[cfg(not(feature = "dns-check"))]
                    Some(_) => return Err("this gateway was built without dns-check".into()),
                    None => tokio::time::sleep(wait).await,
                }
                let mut authorizations = order.authorizations();
                while let Some(a) = authorizations.next().await {
                    let mut a = a.map_err(|e| format!("authorization: {e}"))?;
                    if !pending(a.status)? {
                        continue;
                    }
                    a.challenge(ChallengeType::Dns01)
                        .ok_or("the CA offers no DNS-01 challenge")?
                        .set_ready()
                        .await
                        .map_err(|e| format!("challenge: {e}"))?;
                }
            }
        }
        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_secs(1))
            .timeout(Duration::from_secs(120));
        let status = order
            .poll_ready(&retry)
            .await
            .map_err(|e| format!("validation: {e}"))?;
        if status != OrderStatus::Ready {
            return Err(format!("order is {status:?} after validation"));
        }
        // The new private key: wiped once it is stored.
        let key_pem = zeroize::Zeroizing::new(
            order
                .finalize()
                .await
                .map_err(|e| format!("finalize: {e}"))?,
        );
        let chain_pem = order
            .poll_certificate(&retry)
            .await
            .map_err(|e| format!("certificate: {e}"))?;
        Ok((key_pem, chain_pem))
    })
    .await
    .unwrap_or_else(|_| {
        Err(format!(
            "the order did not complete within {} s",
            ORDER_WORK_LIMIT.as_secs()
        ))
    });
    for t in &tokens {
        challenges.remove(t);
    }
    for (host, answer) in &answers {
        challenges.remove_tls(host, answer);
    }
    if let Some(publisher) = Publisher::of(acme) {
        for (fqdn, value) in &records {
            if let Err(e) = publisher.cleanup(fqdn, value).await {
                tracing::warn!(fqdn = %fqdn, error = %e, "DNS-01 record was not cleaned up");
            }
        }
    }
    let (key_pem, chain_pem) = result?;
    store(acme, c, key_pem.as_bytes(), chain_pem.as_bytes(), None).map(drop)
}

/// Writes a certificate's key, chain and host list into its directory.
///
/// With `unless_held_until`, nothing is written when the stored certificate
/// lasts at least that long (checked under the same lock as the write).
/// Returns whether it wrote.
#[cfg(feature = "acme")]
fn store(
    acme: &Acme,
    c: &AcmeCertificate,
    key_pem: &[u8],
    chain_pem: &[u8],
    unless_held_until: Option<SystemTime>,
) -> Result<bool, String> {
    // Issuance and an import may store the same name at once: one at a
    // time, so a key never lands beside the other's chain.
    let _one = storing();
    if let Some(until) = unless_held_until
        && stored(acme, c)
            .and_then(|e| std::fs::read(&e.cert_path).ok())
            .and_then(|pem| not_after(&pem))
            .is_some_and(|held| held >= until)
    {
        return Ok(false);
    }
    let dir = cert_dir(acme, &c.name);
    private_dir(&acme.storage_dir)?;
    private_dir(&acme.storage_dir.join("certs"))?;
    private_dir(&dir)?;
    // The host list goes first and comes back last: a crash in between
    // leaves no host list, so the certificate counts as missing and is
    // issued again (never a half-written pair taken as stored).
    match std::fs::remove_file(dir.join("hosts")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove {}: {e}", dir.join("hosts").display())),
    }
    write_private(&dir.join("key.pem"), key_pem)?;
    write_private(&dir.join("cert.pem"), chain_pem)?;
    write_private(
        &dir.join(DIRECTORY_FILE),
        (acme.directory_url.clone() + "\n").as_bytes(),
    )?;
    write_private(
        &dir.join("hosts"),
        (sorted_hosts(c).join("\n") + "\n").as_bytes(),
    )?;
    Ok(true)
}

/// Certificates read from one Traefik ACME store, at most.
#[cfg(feature = "acme")]
pub const MAX_IMPORT_CERTIFICATES: usize = 50_000;
/// An imported certificate must still be valid this long.
#[cfg(feature = "acme")]
const IMPORT_MIN_REMAINING: Duration = Duration::from_secs(86_400);

/// What an import of Traefik's ACME store did, per configured certificate.
#[cfg(feature = "acme")]
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct ImportReport {
    /// Certificates now served from Traefik's store.
    pub imported: Vec<String>,
    pub skipped: Vec<ImportSkip>,
    /// Entries of the store that were not usable PEM (not counted per name).
    pub unreadable: usize,
}

#[cfg(feature = "acme")]
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ImportSkip {
    pub name: String,
    pub reason: &'static str,
}

/// Traefik's `acme.json`: resolver name to its account and certificates.
#[cfg(feature = "acme")]
#[derive(Deserialize)]
struct TraefikResolver {
    #[serde(rename = "Certificates", default)]
    certificates: Option<Vec<TraefikCertificate>>,
}

#[cfg(feature = "acme")]
#[derive(Deserialize)]
struct TraefikCertificate {
    domain: TraefikDomain,
    /// Base64 of the PEM chain.
    certificate: String,
    /// Base64 of the PEM key.
    key: String,
}

#[cfg(feature = "acme")]
#[derive(Deserialize)]
struct TraefikDomain {
    main: String,
    #[serde(default)]
    sans: Option<Vec<String>>,
}

/// The roots an imported certificate must chain to: the system's, plus
/// every certificate of `ca_bundle` (a private CA). The ACME client's own
/// connections trust the system's roots, or with a `ca_bundle` only the
/// bundle's ([`bundle_client`]).
#[cfg(feature = "acme")]
fn trusted_roots(
    acme: &Acme,
    provider: &std::sync::Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls_platform_verifier::Verifier, String> {
    let extra = match &acme.ca_bundle {
        Some(p) => bundle_certificates(p)?,
        None => Vec::new(),
    };
    rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider.clone())
        .map_err(|e| format!("trusted roots: {e}"))
}

/// Whether `chain_pem` is valid at `now` for `host` and chains to a
/// trusted root (a staging or self-signed certificate is not).
#[cfg(feature = "acme")]
fn issued_by_a_trusted_ca(
    trust: &rustls_platform_verifier::Verifier,
    chain_pem: &[u8],
    host: &str,
    now: SystemTime,
) -> bool {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    let Ok(chain) = CertificateDer::pem_slice_iter(chain_pem).collect::<Result<Vec<_>, _>>() else {
        return false;
    };
    let Some((leaf, intermediates)) = chain.split_first() else {
        return false;
    };
    let probe = match host.strip_prefix("*.") {
        Some(parent) => format!("ployrix-wildcard-probe.{parent}"),
        None => host.to_owned(),
    };
    let (Ok(name), Ok(since)) = (
        ServerName::try_from(probe),
        now.duration_since(SystemTime::UNIX_EPOCH),
    ) else {
        return false;
    };
    trust
        .verify_server_cert(
            leaf,
            intermediates,
            &name,
            &[],
            UnixTime::since_unix_epoch(since),
        )
        .is_ok()
}

/// Stores, for each configured certificate, a certificate from Traefik's
/// ACME store (`acme.json`, every resolver) that is valid for all its
/// hosts, has a matching key and lasts at least a day more than the one
/// the gateway holds. Nothing of the store is kept besides those files, and
/// errors never quote it (it holds private keys).
#[cfg(feature = "acme")]
pub fn import_traefik(
    acme: &Acme,
    store_json: &[u8],
    provider: &std::sync::Arc<rustls::crypto::CryptoProvider>,
    now: SystemTime,
) -> Result<ImportReport, String> {
    use base64::Engine;
    let trust = trusted_roots(acme, provider)?;
    let resolvers: HashMap<String, Option<TraefikResolver>> = serde_json::from_slice(store_json)
        .map_err(|e| {
            format!(
                "not a Traefik ACME store (line {}, column {})",
                e.line(),
                e.column()
            )
        })?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut report = ImportReport::default();
    // (cert PEM, key PEM) and an index of them by host.
    // The keys are wiped when the import is over.
    let mut found: Vec<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> = Vec::new();
    let mut by_host: HashMap<String, Vec<usize>> = HashMap::new();
    for entry in resolvers
        .into_values()
        .flatten()
        .filter_map(|r| r.certificates)
        .flatten()
    {
        if found.len() >= MAX_IMPORT_CERTIFICATES {
            return Err(format!(
                "the store holds more than {MAX_IMPORT_CERTIFICATES} certificates"
            ));
        }
        let mut entry = entry;
        let key = b64.decode(entry.key.trim()).map(zeroize::Zeroizing::new);
        zeroize::Zeroize::zeroize(&mut entry.key);
        let (Ok(cert), Ok(key)) = (b64.decode(entry.certificate.trim()), key) else {
            report.unreadable += 1;
            continue;
        };
        let i = found.len();
        found.push((cert, key));
        let mut hosts: Vec<String> = std::iter::once(entry.domain.main)
            .chain(entry.domain.sans.into_iter().flatten())
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        hosts.sort();
        hosts.dedup();
        for h in hosts {
            by_host.entry(h).or_default().push(i);
        }
    }
    let lasts = |pem: &[u8]| not_after(pem);
    for c in &acme.certificates {
        let Some(first) = c.hosts.first() else {
            continue;
        };
        let candidates = by_host
            .get(&first.to_ascii_lowercase())
            .map_or(&[][..], Vec::as_slice);
        let best = candidates
            .iter()
            .filter_map(|&i| {
                let (cert, key) = &found[i];
                let end = lasts(cert)?;
                (end > now + IMPORT_MIN_REMAINING
                    && c.hosts
                        .iter()
                        .all(|h| issued_by_a_trusted_ca(&trust, cert, h, now))
                    && crate::tls::load_pem(&c.name, &c.hosts, cert, key, provider).is_ok())
                .then_some((end, i))
            })
            .max_by_key(|(end, _)| *end);
        let Some((end, i)) = best else {
            report.skipped.push(ImportSkip {
                name: c.name.clone(),
                reason: if candidates.is_empty() {
                    "Traefik's store has no certificate for these hosts"
                } else {
                    "Traefik's certificates for these hosts expire within a day, are not yet valid, are not from a CA the gateway trusts (system roots and acme.ca_bundle), or do not match their key or names"
                },
            });
            continue;
        };
        let (cert, key) = &found[i];
        if store(acme, c, key, cert, Some(end))? {
            report.imported.push(c.name.clone());
        } else {
            report.skipped.push(ImportSkip {
                name: c.name.clone(),
                reason: "the gateway already holds a certificate that lasts as long",
            });
        }
    }
    Ok(report)
}

/// Whether an authorization still needs a challenge.
#[cfg(feature = "acme")]
fn pending(status: AuthorizationStatus) -> Result<bool, String> {
    match status {
        AuthorizationStatus::Valid => Ok(false),
        AuthorizationStatus::Pending => Ok(true),
        other => Err(format!("authorization is {other:?}")),
    }
}

/// Where DNS-01 records are published.
#[cfg(feature = "acme")]
enum Publisher<'a> {
    Hook(&'a DnsHook),
    Provider(&'a ployrix_gateway_config::DnsProvider),
}

#[cfg(feature = "acme")]
impl<'a> Publisher<'a> {
    fn of(acme: &'a Acme) -> Option<Self> {
        match (&acme.dns_hook, &acme.dns_provider) {
            (Some(h), _) => Some(Self::Hook(h)),
            (None, Some(p)) => Some(Self::Provider(p)),
            (None, None) => None,
        }
    }

    /// Where the record of `fqdn` goes: to the end of its CNAME, when it is
    /// one. A hook gets the name as it is, and acme-dns has names of its own.
    /// `follow` ends with the first lookup nobody answers: an order may have
    /// a hundred names.
    #[cfg_attr(
        not(feature = "dns-check"),
        allow(clippy::unused_async, unused_variables)
    )]
    async fn record_name(&self, fqdn: String, follow: &mut bool) -> Result<String, String> {
        #[cfg(feature = "dns-check")]
        if let Self::Provider(p) = self
            && p.provider != ployrix_gateway_config::DnsProviderKind::AcmeDns
            && *follow
        {
            use crate::dns_check::NoPlace;
            match crate::dns_check::record_name(&fqdn, p.propagation_check.as_ref()).await {
                Ok(Some(end)) => return Ok(end),
                Ok(None) => {}
                Err(NoPlace::Taken(why)) => return Err(why),
                Err(NoPlace::Unknown(e)) => {
                    *follow = false;
                    tracing::warn!(name = %fqdn, error = %e, "could not look up whether the DNS-01 record's name is a CNAME; the record goes to the name itself");
                }
            }
        }
        Ok(fqdn)
    }

    async fn present(&self, fqdn: &str, value: &str) -> Result<(), String> {
        match self {
            Self::Hook(h) => hook_call(h, "present", fqdn, value).await,
            Self::Provider(p) => crate::dns_provider::present(p, fqdn, value).await,
        }
    }

    async fn cleanup(&self, fqdn: &str, value: &str) -> Result<(), String> {
        match self {
            Self::Hook(h) => hook_call(h, "cleanup", fqdn, value).await,
            Self::Provider(p) => crate::dns_provider::cleanup(p, fqdn, value).await,
        }
    }

    fn propagation(&self) -> (u32, Option<&'a ployrix_gateway_config::PropagationCheck>) {
        match self {
            Self::Hook(h) => (h.propagation_seconds, h.propagation_check.as_ref()),
            Self::Provider(p) => (p.propagation_seconds, p.propagation_check.as_ref()),
        }
    }
}

/// Timeout of one DNS hook call.
#[cfg(feature = "acme")]
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(30);

/// `POST <endpoint>/<action>` with `{"fqdn", "value"}` and basic auth. The
/// password file is read for every call, as a credential file
/// ([`crate::tls::read_credential_file`]). Only the status is used.
#[cfg(feature = "acme")]
pub async fn hook_call(
    hook: &DnsHook,
    action: &str,
    fqdn: &str,
    value: &str,
) -> Result<(), String> {
    use base64::Engine;
    use http_body_util::BodyExt;
    let password = crate::tls::read_credential_file_async(&hook.password_file)
        .await
        .map_err(|e| format!("DNS hook password file: {e}"))?;
    let pair = zeroize::Zeroizing::new(format!(
        "{}:{}",
        hook.username,
        password.trim_end_matches(['\r', '\n'])
    ));
    drop(password);
    let basic = zeroize::Zeroizing::new(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
    ));
    let mut auth = http::HeaderValue::try_from(basic.as_str())
        .map_err(|_| "DNS hook credentials are not a valid header".to_owned())?;
    auth.set_sensitive(true);
    let body = serde_json::to_vec(&serde_json::json!({ "fqdn": fqdn, "value": value }))
        .map_err(|e| e.to_string())?;
    let url = format!("{}/{action}", hook.endpoint.trim_end_matches('/'));
    let req = http::Request::post(&url)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::AUTHORIZATION, auth)
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .map_err(|e| format!("DNS hook URL: {e}"))?;
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .try_with_platform_verifier()
        .map_err(|e| format!("DNS hook TLS: {e}"))?
        .https_or_http()
        .enable_http1()
        .build();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build::<_, http_body_util::Full<bytes::Bytes>>(connector);
    let call = async {
        let resp = client
            .request(req)
            .await
            .map_err(|e| format!("DNS hook {action}: {e}"))?;
        let status = resp.status();
        // Drain a little of the body so the connection closes cleanly.
        let _ = http_body_util::Limited::new(resp.into_body(), 4_096)
            .collect()
            .await;
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("DNS hook {action}: HTTP {}", status.as_u16()))
        }
    };
    tokio::time::timeout(HOOK_TIMEOUT, call)
        .await
        .map_err(|_| format!("DNS hook {action}: timed out"))?
}

#[cfg(feature = "acme")]
pub(crate) fn private_dir(p: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    match b.create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && p.is_dir() => Ok(()),
        Err(e) => Err(format!("create {}: {e}", p.display())),
    }
}

/// Writes through a temporary file and renames it into place.
#[cfg(feature = "acme")]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let fail = |e: std::io::Error| format!("write {}: {e}", path.display());
    // Always a new file of this process's making: one left at the
    // temporary name (with any mode, or a link to somewhere else) is
    // removed, never written into.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp).map_err(fail)?;
    f.write_all(bytes).map_err(fail)?;
    f.sync_all().map_err(fail)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(fail)
}

/// Certificates that left the document whose back-off is still
/// remembered, at most.
#[cfg(feature = "acme")]
pub const MAX_REMEMBERED_BACKOFFS: usize = 1_024;

/// What a failing certificate's back-off is kept under: its sorted host
/// list, so an entry that comes back under another name waits as well.
#[cfg(feature = "acme")]
pub fn backoff_key(c: &AcmeCertificate) -> String {
    sorted_hosts(c).join(",")
}

#[cfg(feature = "acme")]
#[derive(Debug)]
struct Failing {
    failures: u32,
    next: SystemTime,
    error: String,
    failed_at: SystemTime,
    /// No longer in the document; kept until [`MAX_RETRY`] after the last
    /// failure.
    gone: bool,
}

/// Failure count and next attempt per key (a certificate's
/// [`backoff_key`]). A key that leaves the document keeps its entry for
/// [`MAX_RETRY`] after its last failure (at most
/// [`MAX_REMEMBERED_BACKOFFS`] of them, the oldest failures forgotten
/// first): taking a failing certificate out and putting it back does not
/// start its wait over.
#[cfg(feature = "acme")]
#[derive(Debug, Default)]
pub struct Backoff(HashMap<String, Failing>);

#[cfg(feature = "acme")]
impl Backoff {
    pub fn failed(&mut self, name: &str, now: SystemTime, error: String) -> SystemTime {
        let n = self.0.get(name).map_or(0, |e| e.failures).saturating_add(1);
        let delay = FIRST_RETRY
            .checked_mul(1u32.checked_shl(n - 1).unwrap_or(u32::MAX))
            .unwrap_or(MAX_RETRY)
            .min(MAX_RETRY);
        let next = now + delay;
        self.0.insert(
            name.to_owned(),
            Failing {
                failures: n,
                next,
                error,
                failed_at: now,
                gone: false,
            },
        );
        next
    }

    pub fn succeeded(&mut self, name: &str) {
        self.0.remove(name);
    }

    pub fn next(&self, name: &str) -> Option<SystemTime> {
        self.0.get(name).map(|e| e.next)
    }

    pub fn error(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(|e| e.error.as_str())
    }

    /// Marks which keys the document has now; see [`Backoff::retain_at`].
    pub fn retain(&mut self, names: &[&str]) {
        self.retain_at(names, SystemTime::now());
    }

    /// Marks which keys the document has at `now`. The others are kept
    /// until [`MAX_RETRY`] after their last failure, and at most
    /// [`MAX_REMEMBERED_BACKOFFS`] of them.
    pub fn retain_at(&mut self, names: &[&str], now: SystemTime) {
        let names: std::collections::HashSet<&str> = names.iter().copied().collect();
        self.0.retain(|k, e| {
            e.gone = !names.contains(k.as_str());
            !e.gone || now < e.failed_at + MAX_RETRY
        });
        let mut gone: Vec<(SystemTime, &String)> = self
            .0
            .iter()
            .filter(|(_, e)| e.gone)
            .map(|(k, e)| (e.failed_at, k))
            .collect();
        if gone.len() > MAX_REMEMBERED_BACKOFFS {
            gone.sort_unstable();
            let forget: Vec<String> = gone[..gone.len() - MAX_REMEMBERED_BACKOFFS]
                .iter()
                .map(|(_, k)| (*k).clone())
                .collect();
            for k in forget {
                self.0.remove(&k);
            }
        }
    }

    /// Entries held, in the document or remembered.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Orders that certificates from label sources (Docker, Swarm, Consul,
/// Nomad) may start per [`LABEL_ORDER_WINDOW`], all of them together:
/// under the 300 new orders per 3 hours a Let's Encrypt account has, so
/// whoever can start labelled containers cannot spend the account's
/// orders and stall the document's own certificates.
#[cfg(feature = "acme")]
pub const LABEL_ORDERS_PER_WINDOW: usize = 60;
/// Of those, the orders one source (a service or container, by the name
/// of its certificate) may start per window: a source whose names keep
/// failing or changing spends its own share, and the others' certificates
/// are still ordered.
#[cfg(feature = "acme")]
pub const LABEL_ORDERS_PER_SOURCE: usize = 10;
#[cfg(feature = "acme")]
pub const LABEL_ORDER_WINDOW: Duration = Duration::from_secs(3600);
/// Sources remembered at most. Every source held has an order in the
/// window, so only an operator's forced orders can reach this.
#[cfg(feature = "acme")]
const MAX_ORDER_SOURCES: usize = 256;

/// The orders started for label-source certificates in the last
/// [`LABEL_ORDER_WINDOW`]: at most [`LABEL_ORDERS_PER_SOURCE`] for one
/// source and [`LABEL_ORDERS_PER_WINDOW`] for all.
#[cfg(feature = "acme")]
#[derive(Debug, Default)]
pub struct OrderBudget {
    started: std::collections::VecDeque<SystemTime>,
    by_source: HashMap<String, std::collections::VecDeque<SystemTime>>,
    deferred: u64,
}

#[cfg(feature = "acme")]
impl OrderBudget {
    fn expire(&mut self, now: SystemTime) {
        let old = |t: &SystemTime| *t + LABEL_ORDER_WINDOW <= now;
        while self.started.front().is_some_and(old) {
            self.started.pop_front();
        }
        self.by_source.retain(|_, q| {
            while q.front().is_some_and(old) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    fn push(&mut self, source: &str, now: SystemTime) {
        if !self.by_source.contains_key(source)
            && self.by_source.len() >= MAX_ORDER_SOURCES
            && let Some(idle) = self
                .by_source
                .iter()
                .min_by_key(|(_, q)| q.back().copied())
                .map(|(k, _)| k.clone())
        {
            self.by_source.remove(&idle);
        }
        let q = self.by_source.entry(source.to_owned()).or_default();
        if q.len() >= LABEL_ORDERS_PER_SOURCE {
            q.pop_front();
        }
        q.push_back(now);
        self.started.push_back(now);
    }

    /// Takes one order of the window for `source`, or says when the next
    /// one is free for it.
    pub fn take(&mut self, source: &str, now: SystemTime) -> Result<(), SystemTime> {
        self.expire(now);
        let own = self
            .by_source
            .get(source)
            .filter(|q| q.len() >= LABEL_ORDERS_PER_SOURCE)
            .and_then(|q| q.front());
        let all = self
            .started
            .front()
            .filter(|_| self.started.len() >= LABEL_ORDERS_PER_WINDOW);
        match (own, all) {
            (None, None) => {
                self.push(source, now);
                Ok(())
            }
            (own, all) => {
                self.deferred = self.deferred.saturating_add(1);
                // Free when both are: the later of the two.
                let first = own.into_iter().chain(all).max().copied().unwrap_or(now);
                Err(first + LABEL_ORDER_WINDOW)
            }
        }
    }

    /// An order of `source` that starts whatever the window holds (an
    /// operator's "renew now"); it counts.
    pub fn record(&mut self, source: &str, now: SystemTime) {
        self.expire(now);
        if self.started.len() >= LABEL_ORDERS_PER_WINDOW {
            self.started.pop_front();
        }
        self.push(source, now);
    }

    /// Orders of the current window, and how often one had to wait since
    /// the process started.
    pub fn report(&mut self, now: SystemTime) -> (usize, u64) {
        self.expire(now);
        (self.started.len(), self.deferred)
    }
}

#[cfg(feature = "acme")]
pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(all(test, feature = "acme"))]
mod tests {
    use super::*;

    fn acme(dir: &Path) -> Acme {
        Acme {
            directory_url: "https://ca.test/dir".into(),
            agree_to_terms: true,
            contact: vec![],
            storage_dir: dir.to_path_buf(),
            ca_bundle: None,
            renew_before_days: 30,
            dns_hook: None,
            dns_provider: None,
            certificates: vec![],
        }
    }

    #[test]
    fn backoff_doubles_up_to_a_day() {
        let mut b = Backoff::default();
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(b.failed("a", t, "x".into()), t + FIRST_RETRY);
        assert_eq!(b.failed("a", t, "x".into()), t + FIRST_RETRY * 2);
        for _ in 0..40 {
            b.failed("a", t, "x".into());
        }
        assert_eq!(b.next("a"), Some(t + MAX_RETRY));
        b.succeeded("a");
        assert_eq!(b.next("a"), None);
    }

    #[test]
    fn renewal_jitter_is_stable_bounded_and_spread() {
        assert_eq!(jitter_seconds("a"), jitter_seconds("a"));
        let v: std::collections::BTreeSet<u64> = (0..100)
            .map(|i| jitter_seconds(&format!("ployrix-host-{i}")))
            .collect();
        assert!(v.iter().all(|&j| j < 86_400));
        assert!(v.len() > 90, "names spread over the day");
    }

    fn self_signed(hosts: &[&str], year: i32) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(
            hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>(),
        )
        .expect("params");
        params.not_after = rcgen::date_time_ymd(year, 1, 31);
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        (cert.pem(), key.serialize_pem())
    }

    /// A private CA, as a test stands in for Let's Encrypt.
    struct TestCa {
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
        pem: String,
    }

    fn test_ca() -> TestCa {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ployrix import test CA");
        let key = rcgen::KeyPair::generate().expect("key");
        let pem = params.self_signed(&key).expect("ca").pem();
        TestCa {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    /// A certificate from `ca` valid from `from` to `to` days from now.
    fn issued(ca: &TestCa, hosts: &[&str], from: i64, to: i64) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(
            hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>(),
        )
        .expect("params");
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::days(from);
        params.not_after = now + time::Duration::days(to);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.signed_by(&key, &ca.issuer).expect("cert");
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn traefik_certificates_are_imported_only_when_valid_matching_and_newer() {
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let dir = std::env::temp_dir().join(format!("ployrix-acme-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = acme(&dir);
        let cert = |name: &str, hosts: &[&str]| AcmeCertificate {
            name: name.into(),
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            challenge: AcmeChallenge::Http01,
        };
        a.certificates = vec![
            cert("site", &["a.test"]),
            cert("wild", &["*.w.test"]),
            cert("both", &["x.test", "y.test"]),
            cert("expired", &["old.test"]),
            cert("mismatch", &["m.test"]),
            cert("absent", &["none.test"]),
            cert("held", &["h.test"]),
            cert("untrusted", &["u.test"]),
            cert("early", &["e.test"]),
        ];
        let ca = test_ca();
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("ca.pem"), &ca.pem).expect("ca");
        a.ca_bundle = Some(dir.join("ca.pem"));
        let (site_c, site_k) = issued(&ca, &["a.test"], -1, 60);
        let (wild_c, wild_k) = issued(&ca, &["*.w.test"], -1, 60);
        // Covers both names, though Traefik lists them in another order and case.
        let (both_c, both_k) = issued(&ca, &["y.test", "x.test"], -1, 60);
        let (old_c, old_k) = issued(&ca, &["old.test"], -90, -1);
        let (m_c, _) = issued(&ca, &["m.test"], -1, 60);
        let (_, other_k) = issued(&ca, &["m.test"], -1, 60);
        let (held_old_c, held_old_k) = issued(&ca, &["h.test"], -1, 30);
        let (held_c, held_k) = issued(&ca, &["h.test"], -1, 80);
        // A staging or self-signed certificate lasting longer is not trusted.
        let (u_c, u_k) = self_signed(&["u.test"], 2040);
        let (early_c, early_k) = issued(&ca, &["e.test"], 2, 60);
        // The gateway already holds a longer-lived certificate for "held".
        store(
            &a,
            &a.certificates[6],
            held_k.as_bytes(),
            held_c.as_bytes(),
            None,
        )
        .expect("held");
        let entry = |main: &str, sans: &[&str], c: &str, k: &str| serde_json::json!({"domain": {"main": main, "sans": sans}, "certificate": b64(c), "key": b64(k), "Store": "default"});
        let store_json = serde_json::json!({
            "letsencrypt": {
                "Account": {"Email": "", "PrivateKey": "secret-account-key"},
                "Certificates": [
                    entry("a.test", &[], &site_c, &site_k),
                    entry("*.w.test", &[], &wild_c, &wild_k),
                    entry("Y.test", &["x.test"], &both_c, &both_k),
                    entry("old.test", &[], &old_c, &old_k),
                    entry("m.test", &[], &m_c, &other_k),
                    entry("h.test", &[], &held_old_c, &held_old_k),
                    entry("u.test", &[], &u_c, &u_k),
                    entry("e.test", &[], &early_c, &early_k),
                    {"domain": {"main": "bad.test"}, "certificate": "%%%", "key": "%%%"}
                ]
            },
            "other": {"Account": null, "Certificates": null}
        });
        let provider = crate::tls::provider();
        let now = SystemTime::now();
        let report =
            import_traefik(&a, store_json.to_string().as_bytes(), &provider, now).expect("import");
        assert_eq!(report.imported, ["site", "wild", "both"]);
        assert_eq!(report.unreadable, 1);
        let reasons: Vec<(&str, &str)> = report
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.reason))
            .collect();
        assert!(
            reasons[0].0 == "expired" && reasons[0].1.contains("expire within"),
            "{reasons:?}"
        );
        assert!(
            reasons[1].0 == "mismatch" && reasons[1].1.contains("key"),
            "{reasons:?}"
        );
        assert!(
            reasons[2].0 == "absent" && reasons[2].1.contains("no certificate"),
            "{reasons:?}"
        );
        assert!(
            reasons[3].0 == "held" && reasons[3].1.contains("already"),
            "{reasons:?}"
        );
        assert!(
            reasons[4].0 == "untrusted" && reasons[4].1.contains("trusts"),
            "{reasons:?}"
        );
        assert!(
            reasons[5].0 == "early" && reasons[5].1.contains("not yet valid"),
            "{reasons:?}"
        );
        // Without the private CA among the trusted roots, nothing is imported.
        let mut public_roots_only = acme(&dir.join("other"));
        public_roots_only.certificates = a.certificates.clone();
        let none = import_traefik(
            &public_roots_only,
            store_json.to_string().as_bytes(),
            &provider,
            now,
        )
        .expect("import");
        assert!(none.imported.is_empty(), "{none:?}");
        // Imported pairs are what the gateway serves from now on.
        for c in &a.certificates[..3] {
            let e = stored(&a, c).expect("stored");
            crate::tls::check(&e, &provider).expect("loads");
        }
        assert_eq!(
            std::fs::read_to_string(stored(&a, &a.certificates[6]).expect("held").cert_path)
                .expect("read"),
            held_c,
            "a longer-lived certificate is kept"
        );
        // Not a store: the error quotes no content.
        let e = import_traefik(&a, b"{\"x\": \"-----BEGIN PRIVATE KEY-----", &provider, now)
            .expect_err("not json");
        assert!(!e.contains("PRIVATE"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificates_stored_at_once_never_mix_keys_and_chains() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = acme(&dir);
        a.certificates = vec![AcmeCertificate {
            name: "site".into(),
            hosts: vec!["r.test".into()],
            challenge: AcmeChallenge::Http01,
        }];
        let pairs: Vec<(String, String)> = (0..4).map(|_| self_signed(&["r.test"], 2040)).collect();
        let a = std::sync::Arc::new(a);
        let threads: Vec<_> = pairs
            .into_iter()
            .map(|(cert, key)| {
                let a = a.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        store(
                            &a,
                            &a.certificates[0],
                            key.as_bytes(),
                            cert.as_bytes(),
                            None,
                        )
                        .expect("store");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        let e = stored(&a, &a.certificates[0]).expect("stored");
        crate::tls::check(&e, &crate::tls::provider()).expect("key and chain belong together");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_certificates_need_the_same_hosts_and_renew_before_expiry() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["b.test".into(), "a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        assert!(stored(&a, &c).is_none());
        assert!(renew_at(&a, &c).is_none(), "missing: issue now");

        let mut params =
            rcgen::CertificateParams::new(vec!["a.test".into(), "b.test".into()]).expect("params");
        params.not_after = rcgen::date_time_ymd(2040, 1, 31);
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        let d = cert_dir(&a, "site");
        std::fs::create_dir_all(&d).expect("dir");
        write_private(&d.join("cert.pem"), cert.pem().as_bytes()).expect("cert");
        write_private(&d.join("key.pem"), key.serialize_pem().as_bytes()).expect("key");
        write_private(&d.join(DIRECTORY_FILE), b"https://ca.test/dir\n").expect("directory");
        write_private(&d.join("hosts"), b"a.test\nb.test\n").expect("hosts");

        let entry = stored(&a, &c).expect("stored");
        assert_eq!(entry.cert_path, d.join("cert.pem"));
        let end = not_after(cert.pem().as_bytes()).expect("expiry");
        assert_eq!(unix(end), 2_211_580_800, "2040-01-31T00:00:00Z");
        assert_eq!(
            renew_at(&a, &c),
            Some(end - Duration::from_secs(30 * 86_400 + jitter_seconds(&c.name)))
        );

        let other = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        assert!(stored(&a, &other).is_none(), "host list changed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("key.pem"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn short_lived_certificates_renew_at_half_their_lifetime() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-short-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["s.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        let write = |days: i64| {
            let mut params = rcgen::CertificateParams::new(vec!["s.test".into()]).expect("params");
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now;
            params.not_after = now + time::Duration::days(days);
            let key = rcgen::KeyPair::generate().expect("key");
            let pem = params.self_signed(&key).expect("cert").pem();
            store(&a, &c, key.serialize_pem().as_bytes(), pem.as_bytes(), None).expect("store");
            validity(pem.as_bytes()).expect("validity")
        };
        // 6 days against a 30-day window: at half the lifetime, in the future.
        let (start, end) = write(6);
        assert_eq!(
            renew_at(&a, &c),
            Some(start + (end.duration_since(start).expect("order") / 2))
        );
        assert!(renew_at(&a, &c).expect("due") > SystemTime::now());
        // 90 days: the configured window and the name's offset, as before.
        let (_, end) = write(90);
        assert_eq!(
            renew_at(&a, &c),
            Some(end - Duration::from_secs(30 * 86_400 + jitter_seconds("site")))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn after_a_host_change_the_old_certificate_serves_only_the_names_kept() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = acme(&dir);
        let cert = |hosts: &[&str]| AcmeCertificate {
            name: "site".into(),
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            challenge: AcmeChallenge::Http01,
        };
        let old = cert(&["a.test", "www.a.test"]);
        let (pem, key) = self_signed(&["a.test", "www.a.test"], 2040);
        store(&a, &old, key.as_bytes(), pem.as_bytes(), None).expect("store");
        assert_eq!(serving(&a, &old), stored(&a, &old));
        // www leaves, shop joins: only a.test keeps the old certificate,
        // and the change is still due for issuance.
        let new = cert(&["shop.a.test", "a.test"]);
        assert!(stored(&a, &new).is_none());
        assert!(renew_at(&a, &new).is_none(), "issue now");
        let e = serving(&a, &new).expect("kept names");
        assert_eq!(e.hosts, ["a.test"]);
        crate::tls::check(&e, &crate::tls::provider()).expect("loads for the kept name");
        // No name in common: nothing.
        assert!(serving(&a, &cert(&["b.test"])).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_certificate_from_another_directory_is_due_at_once_and_keeps_serving() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let staging = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        let (pem, key) = self_signed(&["a.test"], 2040);
        store(&staging, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        assert_eq!(
            issued_by(&staging, &c).as_deref(),
            Some("https://ca.test/dir")
        );
        assert!(renew_at(&staging, &c).is_some_and(|t| t > SystemTime::now()));

        let mut production = acme(&dir);
        production.directory_url = "https://other-ca.test/dir".into();
        assert!(from_another_directory(&production, &c));
        assert!(renew_at(&production, &c).is_none(), "ordered now");
        // Served until the new one is stored, never dropped.
        assert_eq!(serving(&production, &c), stored(&staging, &c));
        assert!(stored(&production, &c).is_some());
        // Stored from the new directory: not due again.
        store(&production, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        assert!(!from_another_directory(&production, &c));
        assert!(renew_at(&production, &c).is_some_and(|t| t > SystemTime::now()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Renew now" for one certificate while another's order runs, and a new
    /// document before that is over: the pass starts over with the document
    /// and still knows what was asked for.
    #[tokio::test]
    async fn renew_now_outlives_a_new_document() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-now-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // It says nothing to who comes first, and hangs up on all others.
        let ca = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let mut a = acme(&dir);
        a.directory_url = format!("https://{}/dir", ca.local_addr().expect("address"));
        a.certificates = ["new", "kept"]
            .map(|name| AcmeCertificate {
                name: name.into(),
                hosts: vec![format!("{name}.test")],
                challenge: AcmeChallenge::Http01,
            })
            .into();
        let (pem, key) = self_signed(&["kept.test"], 2040);
        store(&a, &a.certificates[1], key.as_bytes(), pem.as_bytes(), None).expect("store");
        let document = |revision: &str| {
            let mut cfg: ployrix_gateway_config::GatewayConfig =
                serde_json::from_value(serde_json::json!({
                    "version": 1,
                    "revision": revision,
                    "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                }))
                .expect("parses");
            cfg.acme = Some(a.clone());
            cfg
        };
        let gateway = crate::Gateway::new(None);
        gateway.apply(document("one")).await.expect("applied");
        let (first, _) = ca.accept().await.expect("the order of `new`");
        gateway.acme_renew_now("kept").expect("known certificate");
        gateway.apply(document("two")).await.expect("applied");
        drop(first);
        tokio::spawn(async move { while ca.accept().await.is_ok() {} });

        // It was ordered: this CA refuses it, which its status tells.
        let mut states = Vec::new();
        for _ in 0..500 {
            let acme = gateway.status().await.acme;
            states = acme.into_iter().map(|c| (c.name, c.state)).collect();
            if states.contains(&("kept".to_owned(), "failing")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let failing = ["new", "kept"].map(|name| (name.to_owned(), "failing"));
        assert_eq!(states, failing);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_trusted_certificate_stored_without_a_directory_gets_the_configured_one() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        let provider = crate::tls::provider();
        let now = SystemTime::now();
        assert!(
            !record_directory(&a, &c, &provider, now).expect("nothing stored"),
            "nothing stored: nothing to record"
        );
        assert!(!cert_dir(&a, "site").join(DIRECTORY_FILE).exists());
        // A private CA the configuration trusts (`ca_bundle`).
        let ca = test_ca();
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("ca.pem"), &ca.pem).expect("ca");
        a.ca_bundle = Some(dir.join("ca.pem"));
        let (pem, key) = issued(&ca, &["a.test"], -1, 60);
        store(&a, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        // As an earlier build left it.
        std::fs::remove_file(cert_dir(&a, "site").join(DIRECTORY_FILE)).expect("remove");
        assert_eq!(issued_by(&a, &c), None, "not known yet");
        // The first pass records the configured directory: no new order.
        assert!(record_directory(&a, &c, &provider, now).expect("record"));
        assert_eq!(
            std::fs::read_to_string(cert_dir(&a, "site").join(DIRECTORY_FILE)).expect("read"),
            "https://ca.test/dir\n"
        );
        assert!(!from_another_directory(&a, &c));
        assert!(
            renew_at(&a, &c).is_some_and(|t| t > SystemTime::now()),
            "no order at upgrade"
        );
        // A later change of directory orders it again, and a later pass
        // keeps what was recorded.
        let mut changed = a.clone();
        changed.directory_url = "https://other-ca.test/dir".into();
        assert!(renew_at(&changed, &c).is_none());
        assert!(!record_directory(&changed, &c, &provider, now).expect("record"));
        assert!(from_another_directory(&changed, &c));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_untrusted_certificate_stored_without_a_directory_is_ordered_again() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        // A staging-like certificate: valid for the name, from no trusted CA.
        let (pem, key) = self_signed(&["a.test"], 2040);
        store(&a, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        std::fs::remove_file(cert_dir(&a, "site").join(DIRECTORY_FILE)).expect("remove");
        let provider = crate::tls::provider();
        assert!(!record_directory(&a, &c, &provider, SystemTime::now()).expect("checked"));
        assert!(
            !cert_dir(&a, "site").join(DIRECTORY_FILE).exists(),
            "the file stays missing"
        );
        assert_eq!(issued_by(&a, &c), None);
        assert!(from_another_directory(&a, &c));
        assert!(renew_at(&a, &c).is_none(), "ordered now");
        // Served until the new one is stored, never dropped.
        assert_eq!(serving(&a, &c), stored(&a, &c));
        assert!(serving(&a, &c).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_urls_compare_without_case_in_scheme_and_host_or_a_trailing_slash() {
        assert!(same_directory(
            "https://acme-v02.api.letsencrypt.org/directory",
            "HTTPS://ACME-v02.API.letsencrypt.org/directory/"
        ));
        assert!(same_directory("https://ca.test", "https://CA.test/"));
        // The path keeps its case, and only one slash is dropped.
        assert!(!same_directory(
            "https://ca.test/Dir",
            "https://ca.test/dir"
        ));
        assert!(!same_directory(
            "https://ca.test/dir//",
            "https://ca.test/dir"
        ));
        assert!(!same_directory(
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "https://acme-v02.api.letsencrypt.org/directory"
        ));
    }

    #[test]
    fn a_recorded_directory_spelled_differently_is_the_same_directory() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-spell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = acme(&dir);
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        let (pem, key) = self_signed(&["a.test"], 2040);
        store(&a, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        let mut respelled = a.clone();
        respelled.directory_url = "https://CA.test/dir/".into();
        assert!(!from_another_directory(&respelled, &c));
        assert!(renew_at(&respelled, &c).is_some_and(|t| t > SystemTime::now()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_issuing_directory_is_shown_without_user_information() {
        let dir = std::env::temp_dir().join(format!("ployrix-acme-user-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = acme(&dir);
        // A stored document from an earlier release may carry one.
        a.directory_url = "https://user:secret@ca.test/dir".into();
        let c = AcmeCertificate {
            name: "site".into(),
            hosts: vec!["a.test".into()],
            challenge: AcmeChallenge::Http01,
        };
        let (pem, key) = self_signed(&["a.test"], 2040);
        store(&a, &c, key.as_bytes(), pem.as_bytes(), None).expect("store");
        assert_eq!(
            issued_by_shown(&a, &c).as_deref(),
            Some("https://ca.test/dir")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn challenges_are_bounded() {
        let c = Challenges::default();
        for i in 0..MAX_CHALLENGES {
            assert!(c.insert(&i.to_string(), "k", "a.test"));
        }
        assert!(!c.insert("one-more", "k", "a.test"));
        assert_eq!(c.get("7").as_deref(), Some("k"));
        c.remove("7");
        assert_eq!(c.get("7"), None);
    }

    #[test]
    fn a_challenge_passed_on_by_another_node_is_answered_only_for_its_host() {
        let c = Challenges::default();
        assert!(c.insert("tok", "tok.thumb", "shop.example"));
        assert_eq!(
            c.get_for_host("tok", "shop.example").as_deref(),
            Some("tok.thumb")
        );
        assert_eq!(
            c.get_for_host("tok", "SHOP.example").as_deref(),
            Some("tok.thumb")
        );
        for other in ["panel.example", "example", "shop.example.evil.test", ""] {
            assert_eq!(c.get_for_host("tok", other), None, "{other:?}");
        }
        assert_eq!(c.get_for_host("unknown", "shop.example"), None);
        // The CA's own request is answered by token, as before.
        assert_eq!(c.get("tok").as_deref(), Some("tok.thumb"));
    }
}

/// The ACME client's files, trusted roots, back-off and order limit.
#[cfg(all(test, feature = "acme", unix))]
mod hardening_tests {
    use super::{Backoff, FIRST_RETRY, write_private};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Dir {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "pgw-check-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("tmp");
        Dir(std::fs::canonicalize(&p).expect("canon"))
    }
    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777
    }

    // ------------------------------------------------------------

    /// a key written where `key.tmp` already exists as a
    /// world-readable regular file. `write_private` opens without
    /// `O_EXCL`, so it reuses that file and its 0666 mode: the key ends up
    /// readable by others.
    #[test]
    fn a_key_is_written_to_a_temporary_file_of_its_own() {
        let d = tmp("temporary-mode");
        let key = d.0.join("certs/example/key.pem");
        std::fs::create_dir_all(key.parent().unwrap()).expect("dir");
        // Another local account prepared key.tmp, 0666.
        let stale = key.with_extension("tmp");
        std::fs::write(&stale, b"").expect("stale");
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o666)).expect("chmod");

        write_private(&key, b"-----BEGIN PRIVATE KEY-----\n").expect("write");
        assert_eq!(
            mode(&key),
            0o600,
            "the private key was written through a pre-existing 0666 key.tmp and kept that mode \
             (write_private uses create+truncate without O_EXCL, so the other account's file and \
             mode survive)"
        );
    }

    /// `key.tmp` is a symlink to a file in another directory. With
    /// no `O_NOFOLLOW`, the key bytes are written through the link, outside
    /// the 0700 storage directory, where its target's owner can read them.
    #[test]
    fn a_key_is_not_written_through_a_link_at_the_temporary_name() {
        let d = tmp("temporary-link");
        let key = d.0.join("certs/example/key.pem");
        std::fs::create_dir_all(key.parent().unwrap()).expect("dir");
        let elsewhere = d.0.join("stolen");
        std::fs::write(&elsewhere, b"").expect("target");
        std::os::unix::fs::symlink(&elsewhere, key.with_extension("tmp")).expect("link");

        let secret = b"-----BEGIN PRIVATE KEY-----\nSECRET\n";
        let _ = write_private(&key, secret);
        let leaked = std::fs::read(&elsewhere).expect("read target");
        assert_ne!(
            leaked,
            secret,
            "the private key bytes were written through the symlink key.tmp to {} (outside the \
             storage directory): write_private opens the temp name without O_NOFOLLOW",
            elsewhere.display()
        );
    }

    // ------------------------------------------------------------

    /// The DNS hook's password file is read as a credential file: one
    /// larger than a credential can be, or one that is not a regular
    /// file, fails the call before anything is sent.
    #[test]
    fn the_hook_password_file_is_read_as_a_credential_file() {
        let d = tmp("hook-password");
        let big = d.0.join("password");
        std::fs::write(
            &big,
            vec![b'a'; 2 * crate::tls::MAX_CREDENTIAL_FILE as usize],
        )
        .expect("write");
        // What the key-file reader does with the same file, 2 MiB long.
        let huge = d.0.join("huge");
        std::fs::write(&huge, vec![b'a'; 2 * 1024 * 1024]).expect("write");
        assert!(crate::tls::read_pem_file(&huge, false).is_err());
        assert!(crate::tls::read_credential_file(&huge).is_err());

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let hook = |file: &Path| ployrix_gateway_config::DnsHook {
            // Nothing listens here; the call must fail before it connects.
            endpoint: "http://127.0.0.1:9".into(),
            username: "u".into(),
            password_file: file.to_path_buf(),
            propagation_seconds: 0,
            propagation_check: None,
        };
        for (file, why) in [
            (big.as_path(), "larger than 65536 bytes"),
            (d.0.as_path(), "not a regular file"),
        ] {
            let err = rt
                .block_on(super::hook_call(
                    &hook(file),
                    "present",
                    "_acme-challenge.a.test.",
                    "v",
                ))
                .expect_err("refused");
            assert_eq!(err, format!("DNS hook password file: {why}"));
        }
    }

    /// With a `ca_bundle` of two roots the ACME client trusts both, as
    /// the import of stored certificates does.
    #[test]
    fn the_acme_client_trusts_every_root_of_a_ca_bundle() {
        let d = tmp("ca-bundle");
        let bundle = d.0.join("ca_bundle.pem");
        // Two self-signed roots in one PEM file.
        let mut pem = String::new();
        for name in ["root-a.test", "root-b.test"] {
            let cert = rcgen::generate_simple_self_signed([name.to_owned()]).expect("cert");
            pem.push_str(&cert.cert.pem());
        }
        std::fs::write(&bundle, &pem).expect("bundle");

        let import_roots = super::bundle_certificates(&bundle).expect("read").len();
        let acme_client_roots = super::bundle_roots(&bundle).expect("roots").len();
        assert_eq!(import_roots, 2);
        assert_eq!(
            import_roots, acme_client_roots,
            "the import trusts {import_roots} roots from the bundle, the ACME client's HTTPS \
             connection {acme_client_roots}"
        );
        assert!(super::bundle_client(&bundle).is_ok());

        // A bundle without a certificate, or with one that is damaged, is
        // refused with its path; never used as "trust nothing".
        let empty = d.0.join("empty.pem");
        std::fs::write(&empty, "# no certificate here\n").expect("write");
        let err = super::bundle_roots(&empty).expect_err("refused");
        assert!(err.ends_with("empty.pem: holds no certificate"), "{err}");
        assert!(super::bundle_client(&empty).is_err());
        let broken = d.0.join("broken.pem");
        std::fs::write(
            &broken,
            format!("{pem}-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"),
        )
        .expect("write");
        assert!(super::bundle_roots(&broken).is_err());
        assert!(
            super::bundle_roots(&d.0).is_err(),
            "a folder is not a bundle"
        );
    }

    /// The back-off of a failing certificate is kept when its entry
    /// leaves the document: one that is removed and put back (a container
    /// stopped and started, or in a crash loop) waits as if it had stayed,
    /// so the CA sees no more failed validations than the back-off allows.
    #[test]
    fn removing_a_certificate_entry_must_not_clear_its_backoff() {
        let mut b = Backoff::default();
        let now = SystemTime::now();
        // A validation failed: the next attempt is pushed out.
        let next = b.failed("site", now, "dns not pointing here".into());
        assert!(next >= now + FIRST_RETRY, "first failure delays the retry");

        // The entry leaves the live document for one pass …
        b.retain(&[]);
        // … and comes back.
        b.retain(&["site"]);

        assert!(
            b.next("site").is_some_and(|t| t > now),
            "after the certificate entry was removed and re-added, no back-off remains \
             (next()={:?}): the next pass orders immediately, so a stop/start loop bypasses the \
             5–40 min wait meant to stay under the CA's failed-validation limit",
            b.next("site")
        );
        // The failure count is kept too: the next failure waits longer.
        let second = b.failed("site", now, "again".into());
        assert_eq!(second, now + 2 * FIRST_RETRY);
    }

    /// A removed entry is remembered for a day after its last failure,
    /// then forgotten; one still in the document is kept however old.
    #[test]
    fn a_removed_entrys_backoff_is_forgotten_a_day_after_its_last_failure() {
        let mut b = Backoff::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        b.failed("gone", t0, "x".into());
        b.failed("kept", t0, "x".into());
        b.retain_at(&["kept"], t0 + super::MAX_RETRY - Duration::from_secs(1));
        assert!(b.next("gone").is_some());
        b.retain_at(&["kept"], t0 + super::MAX_RETRY);
        assert_eq!(b.next("gone"), None);
        b.retain_at(&["kept"], t0 + 30 * super::MAX_RETRY);
        assert!(b.next("kept").is_some());
        assert_eq!(b.len(), 1);
    }

    /// However many failing entries come and go, only so many removed
    /// ones are remembered: the oldest failures are forgotten first.
    #[test]
    fn remembered_backoffs_are_bounded() {
        let mut b = Backoff::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let extra = 10;
        for i in 0..super::MAX_REMEMBERED_BACKOFFS + extra {
            b.failed(
                &format!("c{i}"),
                t0 + Duration::from_secs(i as u64),
                "x".into(),
            );
        }
        b.failed("live", t0, "x".into());
        b.retain_at(&["live"], t0 + Duration::from_secs(3600));
        assert_eq!(b.len(), super::MAX_REMEMBERED_BACKOFFS + 1);
        assert!(b.next("live").is_some(), "an entry of the document stays");
        assert_eq!(b.next("c0"), None, "the oldest failure went first");
        assert_eq!(b.next(&format!("c{}", extra - 1)), None);
        assert!(b.next(&format!("c{extra}")).is_some());
    }

    /// A certificate's back-off goes by its host names, in any order and
    /// under any entry name.
    #[test]
    fn a_backoff_goes_by_the_host_names_not_the_entry_name() {
        let cert = |name: &str, hosts: &[&str]| ployrix_gateway_config::AcmeCertificate {
            name: name.into(),
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            challenge: ployrix_gateway_config::AcmeChallenge::Http01,
        };
        let key = super::backoff_key(&cert("svc-1", &["b.test", "a.test"]));
        assert_eq!(
            key,
            super::backoff_key(&cert("svc-2", &["a.test", "b.test"]))
        );
        assert_ne!(key, super::backoff_key(&cert("svc-1", &["a.test"])));
    }

    /// Certificates from label sources start at most so many orders an
    /// hour; the next one is free an hour after the oldest.
    #[test]
    fn label_source_orders_are_capped_per_hour() {
        use super::{
            LABEL_ORDER_WINDOW, LABEL_ORDERS_PER_SOURCE, LABEL_ORDERS_PER_WINDOW, OrderBudget,
        };
        let mut o = OrderBudget::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        // Many sources, each within its own share.
        let source = |i: usize| format!("svc-{}", i / LABEL_ORDERS_PER_SOURCE);
        for i in 0..LABEL_ORDERS_PER_WINDOW {
            let at = t0 + Duration::from_secs(i as u64);
            assert_eq!(o.take(&source(i), at), Ok(()), "{i}");
        }
        let late = t0 + Duration::from_secs(1800);
        assert_eq!(o.take("another", late), Err(t0 + LABEL_ORDER_WINDOW));
        assert_eq!(o.take("another", late), Err(t0 + LABEL_ORDER_WINDOW));
        assert_eq!(o.report(late), (LABEL_ORDERS_PER_WINDOW, 2));
        // An hour after the first order, one is free again; only one.
        assert_eq!(o.take("another", t0 + LABEL_ORDER_WINDOW), Ok(()));
        assert_eq!(
            o.take("another", t0 + LABEL_ORDER_WINDOW),
            Err(t0 + Duration::from_secs(1) + LABEL_ORDER_WINDOW)
        );
        // An operator's "renew now" starts anyway, counts, and the
        // window never holds more than its limit.
        for i in 0..3 * LABEL_ORDERS_PER_WINDOW {
            o.record(&format!("forced-{i}"), t0 + LABEL_ORDER_WINDOW);
        }
        assert_eq!(o.report(t0 + LABEL_ORDER_WINDOW).0, LABEL_ORDERS_PER_WINDOW);
        assert!(o.by_source.len() <= super::MAX_ORDER_SOURCES);
        assert_eq!(
            o.report(t0 + 3 * LABEL_ORDER_WINDOW).0,
            0,
            "old orders leave the window"
        );
        assert!(o.by_source.is_empty(), "and no source is remembered");
    }

    /// One source whose names keep failing or changing spends its own
    /// share of the hour's orders; the other sources' certificates are
    /// ordered all the same.
    #[test]
    fn one_label_source_cannot_spend_the_orders_of_the_others() {
        use super::{LABEL_ORDER_WINDOW, LABEL_ORDERS_PER_SOURCE, OrderBudget};
        let mut o = OrderBudget::default();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut started = 0;
        for i in 0..500u64 {
            if o.take("noisy", at(i)).is_ok() {
                started += 1;
            }
        }
        assert_eq!(started, LABEL_ORDERS_PER_SOURCE);
        // It waits for its own oldest order to leave the window.
        assert_eq!(o.take("noisy", at(600)), Err(t0 + LABEL_ORDER_WINDOW));
        for i in 0..20 {
            assert_eq!(o.take(&format!("quiet-{i}"), at(700)), Ok(()), "{i}");
        }
        // Forced orders count against the source and keep its list short.
        for _ in 0..12 {
            o.record("noisy", at(800));
        }
        assert_eq!(o.by_source["noisy"].len(), LABEL_ORDERS_PER_SOURCE);
        assert_eq!(
            o.take("noisy", at(900)),
            Err(at(800) + LABEL_ORDER_WINDOW),
            "its forced orders count"
        );
        assert_eq!(o.take("quiet-0", at(900)), Ok(()));
    }

    /// While the entry stays, the back-off is kept and grows per failure.
    #[test]
    fn a_backoff_is_kept_while_the_entry_stays() {
        let mut b = Backoff::default();
        let now = SystemTime::now();
        b.failed("site", now, "x".into());
        b.retain(&["site"]);
        let first = b.next("site").expect("kept");
        assert!(first > now);
        let second = b.failed("site", now, "x".into());
        assert!(
            second.duration_since(now).expect("future") >= 2 * FIRST_RETRY,
            "the delay doubles on the second failure"
        );
    }
}
