//! Client certificates per route (`client_certificate`, ADR G0016).
//!
//! The handshake only asks for a certificate, on names some route wants one
//! for, and proves that the client holds its key. Whether that certificate
//! is good enough is decided for every request, by the route it reaches: a
//! connection made for one name can carry requests for another, so nothing
//! the handshake decided could be relied on. What a [`Presented`]
//! certificate says is therefore unverified until a route checked it.

use crate::client::Body;
use crate::proxy::{ConnInfo, status};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use ployrix_gateway_config::{ConfigError, GatewayConfig, MiddlewareKind};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ServerConfig, WebPkiClientVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a connection's certificate counts as checked: one that expires
/// while its connection stays open is refused at most this much later.
const CHECKED_FOR: Duration = Duration::from_secs(60);

/// Answers kept per connection: routes with authorities of their own do not
/// make every request a verification.
const MAX_CHECKED: usize = 8;

/// Most bytes of authority names a handshake lists. The list is optional
/// and has to fit in one 64 KiB field; beyond this it is left out, and the
/// client offers any certificate it has.
const MAX_HINT_BYTES: usize = 16 * 1024;

/// What the handshake learned of the client.
#[derive(Debug, Default)]
pub enum ClientCert {
    /// No certificate was asked for on this connection.
    #[default]
    NotAsked,
    /// Asked for; `None`: the client has none.
    Asked(Option<Box<Presented>>),
}

/// A certificate whose key the client holds, and nothing more.
#[derive(Debug)]
pub struct Presented {
    chain: Vec<CertificateDer<'static>>,
    identity: OnceLock<Identity>,
    /// The authorities asked last, the newest at the end.
    checked: Mutex<Vec<Checked>>,
}

/// Which authority was asked, when, and whether it took the certificate.
type Checked = (Arc<Authority>, Instant, bool);

#[derive(Debug)]
struct Identity {
    fingerprint: [u8; 32],
    /// The subject's common names; nearly always one.
    common_names: Vec<String>,
    alternative: Vec<String>,
    /// Every name could be read: `deny` can be answered.
    readable: bool,
}

impl Identity {
    fn of(der: &CertificateDer<'_>) -> Self {
        use x509_parser::extensions::GeneralName;
        let mut fingerprint = [0; 32];
        fingerprint
            .copy_from_slice(ring::digest::digest(&ring::digest::SHA256, der.as_ref()).as_ref());
        let mut me = Self {
            fingerprint,
            common_names: Vec::new(),
            alternative: Vec::new(),
            readable: false,
        };
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
            return me;
        };
        me.readable = true;
        for cn in cert.subject().iter_common_name() {
            match cn.as_str() {
                Ok(cn) => me.common_names.push(cn.to_owned()),
                Err(_) => me.readable = false,
            }
        }
        let san = cert.subject_alternative_name();
        me.readable &= san.is_ok();
        if let Ok(Some(san)) = san {
            for n in &san.value.general_names {
                match n {
                    GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                        me.alternative.push((*s).to_owned());
                    }
                    // Its bytes are no text.
                    GeneralName::Invalid(..) => me.readable = false,
                    _ => {}
                }
            }
        }
        me
    }

    /// The common name, when there is exactly one: with several, or one that
    /// does not read, nobody could say which the application means.
    fn common_name(&self) -> Option<&String> {
        match &self.common_names[..] {
            [one] if self.readable => Some(one),
            _ => None,
        }
    }
}

impl Presented {
    fn new(chain: Vec<CertificateDer<'static>>) -> Self {
        Self {
            chain,
            identity: OnceLock::new(),
            checked: Mutex::new(Vec::new()),
        }
    }

    fn identity(&self) -> &Identity {
        self.identity.get_or_init(|| Identity::of(&self.chain[0]))
    }

    fn good_for(&self, authority: &Arc<Authority>) -> bool {
        let mut checked = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        checked.retain(|(_, at, _)| at.elapsed() < CHECKED_FOR);
        if let Some((_, _, good)) = checked.iter().find(|(by, ..)| Arc::ptr_eq(by, authority)) {
            return *good;
        }
        let good = authority.takes(&self.chain);
        if checked.len() == MAX_CHECKED {
            checked.remove(0);
        }
        checked.push((authority.clone(), Instant::now(), good));
        good
    }
}

/// The client's certificate after a handshake that asked for one.
pub(crate) fn presented(session: &rustls::ServerConnection) -> ClientCert {
    ClientCert::Asked(
        session
            .peer_certificates()
            .filter(|c| !c.is_empty())
            .map(|c| Box::new(Presented::new(c.to_vec()))),
    )
}

/// Serial numbers by the issuer's name (DER).
type Revoked = HashMap<Box<[u8]>, HashSet<Vec<u8>>>;

/// Who a route takes certificates from.
#[derive(Debug)]
struct Authority {
    verifier: Arc<dyn ClientCertVerifier>,
    /// Every certificate a current list names.
    /// The verifier reads only the first list that speaks for a certificate;
    /// an authority can have several that do (a full one and one per
    /// distribution point), and each of them counts.
    revoked: Revoked,
}

impl Authority {
    fn takes(&self, chain: &[CertificateDer<'static>]) -> bool {
        if let Err(e) = (self.verifier).verify_client_cert(&chain[0], &chain[1..], UnixTime::now())
        {
            tracing::debug!(error = %e, "client certificate refused");
            return false;
        }
        self.revoked.is_empty() || !chain.iter().any(|c| self.names(c))
    }

    fn names(&self, cert: &CertificateDer<'_>) -> bool {
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(cert) else {
            return true;
        };
        let found = (self.revoked.get(cert.issuer().as_raw()))
            .is_some_and(|s| s.contains(&cert.tbs_certificate.serial.to_bytes_be()));
        if found {
            tracing::debug!("client certificate refused: revoked");
        }
        found
    }
}

/// The authority of `c`; the error names the field it is about.
fn authority(
    c: &ployrix_gateway_config::ClientCertificate,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<Authority>, (&'static str, String)> {
    let roots = roots(&c.ca).map_err(|e| ("ca", e))?;
    let (lists, revoked) = match &c.crl {
        Some(pem) => current_lists(pem).map_err(|e| ("crl", e))?,
        None => Default::default(),
    };
    // The library's defaults, on purpose: the whole chain is looked up, and
    // a certificate no list covers is refused. A list past its next update
    // still counts: refusing everyone would turn a late list into an outage.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .with_crls(lists)
        .build()
        .map_err(|e| (if c.crl.is_some() { "crl" } else { "ca" }, e.to_string()))?;
    Ok(Arc::new(Authority { verifier, revoked }))
}

type Lists = (Vec<CertificateRevocationListDer<'static>>, Revoked);

/// The lists in `pem` without those a newer one replaces (same issuer, key
/// and scope), in whatever order they were pasted, and what they name.
fn current_lists(pem: &str) -> Result<Lists, String> {
    use x509_parser::prelude::FromDer;
    use x509_parser::revocation_list::CertificateRevocationList;
    let ders = CertificateRevocationListDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("bad PEM: {e}"))?;
    if ders.is_empty() {
        return Err("holds no revocation list".into());
    }
    let mut current: HashMap<_, (_, usize)> = HashMap::new();
    let mut lists = Vec::with_capacity(ders.len());
    for (i, der) in ders.iter().enumerate() {
        let (_, l) = CertificateRevocationList::from_der(der)
            .map_err(|e| format!("not a revocation list: {e}"))?;
        // issuingDistributionPoint and authorityKeyIdentifier, as they are.
        let part = |oid: [u64; 4]| {
            (l.extensions().iter())
                .find(|e| e.oid.iter().is_some_and(|o| o.eq(oid)))
                .map(|e| e.value.to_vec())
        };
        let scope = (
            l.issuer().as_raw().to_vec(),
            part([2, 5, 29, 28]),
            part([2, 5, 29, 35]),
        );
        // The number settles two of the same second.
        let issued = (l.last_update().timestamp(), l.crl_number().cloned());
        match current.entry(scope) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert((issued, i));
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                if issued > e.get().0 {
                    e.insert((issued, i));
                }
            }
        }
        lists.push(l);
    }
    let mut kept: Vec<usize> = current.into_values().map(|(_, i)| i).collect();
    kept.sort_unstable();
    let mut revoked = Revoked::new();
    for l in kept.iter().map(|i| &lists[*i]) {
        revoked
            .entry(l.issuer().as_raw().into())
            .or_default()
            .extend(
                l.iter_revoked_certificates()
                    .map(|r| r.serial().to_bytes_be()),
            );
    }
    let kept = kept.iter().map(|i| ders[*i].clone()).collect();
    Ok((kept, revoked))
}

/// Says in the log which of `c`'s revocation lists should have been
/// replaced by now.
fn report_old_lists(route: &str, c: &ployrix_gateway_config::ClientCertificate) {
    use x509_parser::prelude::FromDer;
    for l in c
        .crl
        .iter()
        .flat_map(|pem| CertificateRevocationListDer::pem_slice_iter(pem.as_bytes()))
    {
        let Ok(l) = l else { continue };
        let Ok((_, l)) = x509_parser::revocation_list::CertificateRevocationList::from_der(&l)
        else {
            continue;
        };
        if let Some(next) = l.next_update()
            && next < x509_parser::time::ASN1Time::now()
        {
            tracing::warn!(route, issuer = %l.issuer(), next_update = %next,
                "client_certificate.crl is past its next update; certificates revoked since are still accepted");
        }
    }
}

fn roots(pem: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let c = c.map_err(|e| format!("bad PEM: {e}"))?;
        roots
            .add(c)
            .map_err(|e| format!("not usable as an authority: {e}"))?;
    }
    if roots.is_empty() {
        return Err("holds no certificate".into());
    }
    Ok(roots)
}

/// Whether every route's authorities load, before a document is applied.
pub fn check_document(cfg: &GatewayConfig) -> Result<(), ConfigError> {
    for (i, r) in cfg.routes.iter().enumerate() {
        if let Some(c) = &r.middlewares.client_certificate {
            authority(c, crate::tls::provider()).map_err(|(field, message)| ConfigError {
                path: format!("routes[{i}].middlewares.client_certificate.{field}"),
                message,
            })?;
            report_old_lists(&r.id, c);
        }
    }
    Ok(())
}

/// The entries of `allow` or `deny`.
#[derive(Debug)]
struct Listed {
    fingerprints: Box<[[u8; 32]]>,
    names: Box<[String]>,
}

impl Listed {
    fn compile(entries: &[String]) -> Result<Self, String> {
        let (mut fingerprints, mut names) = (Vec::new(), Vec::new());
        for e in entries {
            match ployrix_gateway_config::fingerprint_entry(e) {
                Some(f) => fingerprints.push(f?),
                None => names.push(e.clone()),
            }
        }
        Ok(Self {
            fingerprints: fingerprints.into(),
            names: names.into(),
        })
    }

    fn is_empty(&self) -> bool {
        self.fingerprints.is_empty() && self.names.is_empty()
    }

    fn name(&self, who: &Identity) -> bool {
        self.fingerprints.contains(&who.fingerprint)
            || self
                .names
                .iter()
                .any(|n| who.common_name() == Some(n) || who.alternative.contains(n))
    }

    /// As a list of refusals: any of several common names counts, and so
    /// does a name that cannot be read.
    fn may_name(&self, who: &Identity) -> bool {
        self.name(who)
            || (!self.names.is_empty() && !who.readable)
            || self.names.iter().any(|n| who.common_names.contains(n))
    }
}

/// A route's compiled `client_certificate`.
#[derive(Debug)]
pub struct Policy {
    authority: Arc<Authority>,
    allow: Listed,
    deny: Listed,
    name_header: Option<HeaderName>,
    fingerprint_header: Option<HeaderName>,
}

impl Policy {
    pub fn compile(c: &ployrix_gateway_config::ClientCertificate) -> Result<Self, String> {
        let header = |h: &Option<String>| {
            h.as_deref()
                .map(|h| HeaderName::try_from(h).map_err(|e| e.to_string()))
                .transpose()
        };
        Ok(Self {
            authority: authority(c, crate::tls::provider()).map_err(|(_, e)| e)?,
            allow: Listed::compile(&c.allow)?,
            deny: Listed::compile(&c.deny)?,
            name_header: header(&c.name_header)?,
            fingerprint_header: header(&c.fingerprint_header)?,
        })
    }

    fn allows(&self, who: &Identity) -> bool {
        !self.deny.may_name(who) && (self.allow.is_empty() || self.allow.name(who))
    }

    /// `None`: the request goes on, with what the application is told of
    /// the certificate. Otherwise the refusal.
    pub(crate) fn check<B>(&self, req: &mut Request<B>, conn: &ConnInfo) -> Option<Response<Body>> {
        let told = [&self.name_header, &self.fingerprint_header];
        // Whatever happens next, the client's own copies are gone.
        for name in told.into_iter().flatten() {
            crate::proxy::strip_header(req.headers_mut(), name);
        }
        let shown = match &conn.client_cert {
            // Made for a name that needs none, or before the route did: the
            // client is told to come back on a connection of its own.
            ClientCert::NotAsked if conn.tls => {
                return Some(status(StatusCode::MISDIRECTED_REQUEST));
            }
            ClientCert::NotAsked | ClientCert::Asked(None) => None,
            ClientCert::Asked(Some(p)) => Some(p),
        };
        let Some(who) = shown
            .filter(|p| p.good_for(&self.authority))
            .map(|p| p.identity())
            .filter(|who| self.allows(who))
        else {
            // A connection made for another name may have been asked for
            // another authority's certificate: on one of its own the client
            // gets to show the right one.
            let elsewhere = conn.tls
                && conn.sni.as_deref().is_some_and(|sni| {
                    crate::host::request_host_cow(req).is_ok_and(|host| host != sni)
                });
            return Some(status(if elsewhere {
                StatusCode::MISDIRECTED_REQUEST
            } else {
                StatusCode::FORBIDDEN
            }));
        };
        self.tell(req.headers_mut(), who);
        None
    }

    fn tell(&self, h: &mut HeaderMap, who: &Identity) {
        let mut set = Vec::new();
        if let (Some(name), Some(cn)) = (&self.name_header, who.common_name())
            && let Ok(v) = HeaderValue::try_from(encoded(cn))
        {
            h.insert(name.clone(), v);
            set.push(name.clone());
        }
        if let Some(name) = &self.fingerprint_header
            && let Ok(v) = HeaderValue::try_from(hex(&who.fingerprint))
        {
            h.insert(name.clone(), v);
            set.push(name.clone());
        }
        if !set.is_empty() {
            crate::proxy::keep_from_connection(h, &set);
        }
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Percent-encoded but for letters, digits and `-._~@`, so no name can be
/// taken for two or end the header.
fn encoded(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes().fold(String::with_capacity(s.len()), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}

/// The names of one listener that need a certificate, each with `T` for the
/// authorities its routes trust.
#[derive(Debug)]
struct Hosts<T> {
    exact: HashMap<Box<str>, T>,
    /// By the parent of a `*.` name.
    wildcard: HashMap<Box<str>, T>,
    any: Option<T>,
}

type Names = Vec<DistinguishedName>;

impl Default for Hosts<Names> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
            any: None,
        }
    }
}

impl Hosts<Names> {
    fn add(&mut self, host: &str, authorities: &[DistinguishedName]) {
        let host = host.to_ascii_lowercase();
        let names = match host.strip_prefix("*.") {
            Some(parent) => self.wildcard.entry(parent.into()).or_default(),
            None if host == "*" => self.any.get_or_insert_default(),
            None => self.exact.entry(host.into()).or_default(),
        };
        for a in authorities {
            if !names.iter().any(|n| n.as_ref() == a.as_ref()) {
                names.push(a.clone());
            }
        }
    }
}

/// Which handshakes ask for a certificate, and the settings they use.
#[derive(Debug)]
pub struct Asking {
    listeners: HashMap<Box<str>, Hosts<Arc<ServerConfig>>>,
    /// Names no authority: for a handshake that may be for several names.
    open: Arc<ServerConfig>,
}

impl Asking {
    /// `None` when no route wants a certificate.
    pub(crate) fn of(
        cfg: &GatewayConfig,
        store: Arc<arc_swap::ArcSwap<crate::snapshot::Snapshot>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Option<Self>, rustls::Error> {
        let mut listeners: HashMap<Box<str>, Hosts<Names>> = HashMap::new();
        for r in &cfg.routes {
            let Some(c) = &r.middlewares.client_certificate else {
                continue;
            };
            if !r.middlewares.runs(MiddlewareKind::ClientCertificate) {
                continue;
            }
            let a = authority(c, provider.clone());
            let names = a
                .as_ref()
                .map_or(&[][..], |a| a.verifier.root_hint_subjects());
            for l in &r.listeners {
                let hosts = listeners.entry(l.as_str().into()).or_default();
                r.hosts.iter().for_each(|h| hosts.add(h, names));
            }
        }
        if listeners.is_empty() {
            return Ok(None);
        }
        let build = |hints: Names| {
            let asker = Arc::new(Asker {
                hints,
                provider: provider.clone(),
            });
            crate::tls::server_config_asking(store.clone(), provider.clone(), Some(asker))
        };
        let open = Arc::new(build(Names::new())?);
        // One per set of authorities, with one session store for all: a
        // resumed session is of its own name, and checked like a new one.
        let mut made: HashMap<Vec<u8>, Arc<ServerConfig>> = HashMap::new();
        let mut config = |hints: Names| {
            let mut key = Vec::new();
            for h in &hints {
                key.extend_from_slice(&(h.as_ref().len() as u64).to_be_bytes());
                key.extend_from_slice(h.as_ref());
            }
            if hints.is_empty() || key.len() > MAX_HINT_BYTES {
                return Ok(open.clone());
            }
            if let Some(c) = made.get(&key) {
                return Ok(c.clone());
            }
            let mut c = build(hints)?;
            c.session_storage = open.session_storage.clone();
            let c = Arc::new(c);
            made.insert(key, c.clone());
            Ok::<_, rustls::Error>(c)
        };
        let mut all = |m: HashMap<Box<str>, Names>| {
            m.into_iter()
                .map(|(h, n)| Ok((h, config(n)?)))
                .collect::<Result<HashMap<_, _>, rustls::Error>>()
        };
        let mut out = HashMap::with_capacity(listeners.len());
        for (l, h) in listeners {
            let any = h.any.map(|n| HashMap::from([("*".into(), n)]));
            let hosts = Hosts {
                exact: all(h.exact)?,
                wildcard: all(h.wildcard)?,
                any: match any {
                    Some(m) => all(m)?.into_values().next(),
                    None => None,
                },
            };
            out.insert(l, hosts);
        }
        Ok(Some(Self {
            listeners: out,
            open,
        }))
    }

    pub(crate) fn on(&self, listener: &str) -> bool {
        self.listeners.contains_key(listener)
    }

    /// The settings of a handshake for `sni` on `listener` that asks;
    /// `None`: it does not. One without a name may be for any of them.
    pub(crate) fn config(&self, listener: &str, sni: Option<&str>) -> Option<Arc<ServerConfig>> {
        let h = self.listeners.get(listener)?;
        let Some(sni) = sni else {
            return Some(self.open.clone());
        };
        let sni = sni.to_ascii_lowercase();
        let parent = sni.split_once('.').and_then(|(_, p)| h.wildcard.get(p));
        let mut found = [h.exact.get(sni.as_str()), parent, h.any.as_ref()]
            .into_iter()
            .flatten();
        let first = found.next()?;
        // The path decides between their routes, and it is not known yet.
        Some(if found.all(|c| Arc::ptr_eq(c, first)) {
            first.clone()
        } else {
            self.open.clone()
        })
    }
}

/// Asks for a certificate, takes a handshake without one, and checks only
/// that the client holds the key of the one it shows.
#[derive(Debug)]
pub(crate) struct Asker {
    hints: Vec<DistinguishedName>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for Asker {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Decided per request by `Policy::check`; see the module's text.
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_encoded_so_that_it_stays_one_value() {
        assert_eq!(encoded("bob@a.test"), "bob@a.test");
        assert_eq!(encoded("bob, CN=admin\r\n"), "bob%2C%20CN%3Dadmin%0D%0A");
        assert_eq!(encoded("Büro"), "B%C3%BCro");
    }
}
