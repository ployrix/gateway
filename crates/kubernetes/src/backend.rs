//! What surrounds a rule's backends: TLS to them (BackendTLSPolicy),
//! copies of requests, time limits, retries and CORS.

use crate::model::*;
use crate::translate::{Condition, Key, cond};
use ployrix_gateway_config as gc;
use std::collections::{BTreeMap, BTreeSet};

/// The longest time a rule may set (the gateway's own limit), in ms.
const LONGEST: u64 = 3_600_000;
/// Most ancestors in a policy's status (the API's limit).
pub(crate) const MAX_ANCESTORS: usize = 16;

/// A Gateway API duration (`1h30m`, `500ms`) in milliseconds: one to four
/// numbers of at most five digits, each with a unit.
fn duration_ms(s: &str) -> Option<u64> {
    let mut rest = s;
    let mut total = 0_u64;
    for _ in 0..4 {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=5).contains(&digits) {
            return None;
        }
        let (n, unit) = rest.split_at(digits);
        let (factor, len) = match unit.as_bytes() {
            [b'm', b's', ..] => (1, 2),
            [b's', ..] => (1_000, 1),
            [b'm', ..] => (60_000, 1),
            [b'h', ..] => (3_600_000, 1),
            _ => return None,
        };
        total += n.parse::<u64>().ok()? * factor;
        rest = &unit[len..];
        if rest.is_empty() {
            return Some(total);
        }
    }
    None
}

/// `timeouts` of a rule, in ms; 0 turns a limit off.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Times {
    request: Option<u64>,
    backend: Option<u64>,
}

impl Times {
    pub(crate) fn of(i: usize, t: Option<&HttpTimeouts>) -> Result<Self, String> {
        let read = |field: &str, v: Option<&String>| match v {
            None => Ok(None),
            Some(v) => match duration_ms(v) {
                Some(ms) if ms == 0 || (10..=LONGEST).contains(&ms) => Ok(Some(ms)),
                Some(_) => Err(format!(
                    "rules[{i}].timeouts.{field}: {v} is not supported (0s, or 10ms to 1h)"
                )),
                None => Err(format!("rules[{i}].timeouts.{field}: {v:?} is no duration")),
            },
        };
        Ok(Self {
            request: read("request", t.and_then(|t| t.request.as_ref()))?,
            backend: read("backendRequest", t.and_then(|t| t.backend_request.as_ref()))?,
        })
    }

    /// Both end when the response starts; its body has the gateway's idle
    /// limit, so a long download is not cut off.
    pub(crate) fn apply(self, t: &mut gc::UpstreamTimeouts) {
        let open = |ms: u64| if ms == 0 { LONGEST } else { ms };
        if let Some(ms) = self.request {
            t.total_ms = ms;
            // Without a limit of its own an attempt may take all of it.
            t.response_header_ms = open(ms);
        }
        if let Some(ms) = self.backend {
            t.response_header_ms = open(ms);
        }
        if self.request.is_some() || self.backend.is_some() {
            let whole = open(t.total_ms);
            t.connect_ms = t.connect_ms.min(t.response_header_ms).min(whole);
        }
    }
}

pub(crate) fn retry(i: usize, r: &HttpRetry) -> Result<Option<gc::RetryPolicy>, String> {
    let retries = r.attempts.unwrap_or(1);
    if retries == 0 {
        return Ok(None);
    }
    if retries > 4 {
        return Err(format!(
            "rules[{i}].retry.attempts: at most 4 are supported"
        ));
    }
    if let Some(c) = r
        .codes
        .iter()
        .find(|c| !(**c == 429 || (500..=599).contains(*c)))
    {
        return Err(format!(
            "rules[{i}].retry.codes: {c} is not supported (429 and 500-599 are)"
        ));
    }
    let backoff_ms = match &r.backoff {
        None => 25,
        Some(b) => duration_ms(b)
            .filter(|ms| *ms <= 5_000)
            .ok_or_else(|| format!("rules[{i}].retry.backoff: at most 5s is supported"))?,
    };
    let mut statuses = r.codes.clone();
    statuses.sort_unstable();
    statuses.dedup();
    Ok(Some(gc::RetryPolicy {
        attempts: retries + 1,
        methods: ["GET", "HEAD", "OPTIONS"].map(String::from).to_vec(),
        on_connect_failure: true,
        on_timeout: false,
        statuses,
        per_try_timeout_ms: None,
        deadline_ms: None,
        backoff_ms,
        max_backoff_ms: (backoff_ms * 4).clamp(250, 10_000),
        budget_percent: 20,
        min_retries_per_second: 3,
    }))
}

pub(crate) fn cors(i: usize, c: &CorsFilter) -> Result<gc::Cors, String> {
    let policy = gc::Cors {
        allow_origins: c.allow_origins.clone(),
        allow_methods: if c.allow_methods.is_empty() {
            ["GET", "HEAD", "POST"].map(String::from).to_vec()
        } else {
            c.allow_methods.clone()
        },
        allow_headers: c.allow_headers.clone(),
        expose_headers: c.expose_headers.clone(),
        allow_credentials: c.allow_credentials.unwrap_or(false),
        max_age_seconds: u32::try_from(c.max_age.unwrap_or(5).max(0))
            .unwrap_or(gc::MAX_CORS_AGE_SECONDS)
            .min(gc::MAX_CORS_AGE_SECONDS),
    };
    match policy.problems().first() {
        None => Ok(policy),
        Some(e) => Err(format!("rules[{i}]: CORS: {}", e.message)),
    }
}

/// Where copies of a rule's requests go, and the share copied.
#[derive(Debug, Clone)]
pub(crate) struct Mirror {
    pub backend: BackendRef,
    percent: u32,
}

impl Mirror {
    /// None for a share of zero.
    pub(crate) fn of(i: usize, m: &RequestMirror) -> Result<Option<Self>, String> {
        let percent = match (m.percent, &m.fraction) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "rules[{i}]: RequestMirror takes percent or fraction, not both"
                ));
            }
            (Some(p), None) => p,
            (None, None) => 100,
            (None, Some(f)) => {
                let of = u64::from(f.denominator.unwrap_or(100));
                let share = u64::from(f.numerator) * 100;
                if of == 0 || share > of * 100 {
                    return Err(format!(
                        "rules[{i}]: RequestMirror: not a share of requests"
                    ));
                }
                if share % of != 0 {
                    return Err(format!(
                        "rules[{i}]: RequestMirror: only whole percents are supported"
                    ));
                }
                u32::try_from(share / of).unwrap_or(100)
            }
        };
        if percent > 100 {
            return Err(format!("rules[{i}]: RequestMirror: more than 100 percent"));
        }
        Ok((percent > 0).then(|| Self {
            backend: m.backend_ref.clone(),
            percent,
        }))
    }

    /// Everything of the request that the gateway ever copies.
    pub(crate) fn policy(&self, upstream: String) -> gc::MirrorPolicy {
        gc::MirrorPolicy {
            upstream,
            percent: self.percent,
            methods: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
                .map(String::from)
                .to_vec(),
            allow_writes: true,
            body: true,
            max_body_bytes: 65_536,
            include_query: true,
            exclude_headers: Vec::new(),
            timeout_ms: 2_000,
            max_in_flight: 32,
        }
    }
}

/// What a policy looked at for one Service port says.
pub(crate) enum BackendTls {
    /// No policy: the Service is reached without TLS.
    None,
    Tls(gc::UpstreamTls),
    /// A policy that cannot be followed. The Service is not reached at all:
    /// never without the TLS somebody asked for.
    Refused(String),
}

/// The Gateways a policy has an effect on, and whether it was the one
/// chosen somewhere.
#[derive(Debug, Default)]
pub(crate) struct Used {
    pub chosen: bool,
    pub gateways: BTreeSet<Key>,
}

/// A policy's status, for each Gateway it has an effect on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatus {
    pub gateways: Vec<Key>,
    pub conditions: Vec<Condition>,
}

/// Policies for port `port` of a Service, the one that counts first: one
/// that names the port before one for the whole Service, then the oldest.
pub(crate) fn policies<'a>(
    c: &'a Cluster,
    ns: &str,
    service: &str,
    port: &str,
) -> Vec<&'a Object<BackendTlsPolicySpec>> {
    let mut found: Vec<(bool, &Object<BackendTlsPolicySpec>)> = c
        .backend_tls
        .iter()
        .filter(|p| p.meta.namespace == ns)
        .filter_map(|p| {
            p.spec
                .target_refs
                .iter()
                .filter(|t| t.group.is_empty() && t.kind == "Service" && t.name == service)
                .filter_map(|t| match t.section_name.as_deref() {
                    None => Some(false),
                    Some(s) if s == port => Some(true),
                    Some(_) => None,
                })
                .max()
                .map(|named| (named, p))
        })
        .collect();
    found.sort_by(|(an, a), (bn, b)| {
        bn.cmp(an)
            .then_with(|| crate::translate::age(&a.meta).cmp(&crate::translate::age(&b.meta)))
    });
    found.into_iter().map(|(_, p)| p).collect()
}

/// What `p` asks for, or why it cannot be followed: the reason of the
/// failed condition (`true`: ResolvedRefs, else Accepted) and the text.
fn read(
    c: &Cluster,
    p: &Object<BackendTlsPolicySpec>,
) -> Result<gc::UpstreamTls, (bool, &'static str, String)> {
    let v = &p.spec.validation;
    let invalid = |why: &str| (false, "Invalid", why.to_owned());
    if v.hostname.is_empty() {
        return Err(invalid("validation.hostname is missing"));
    }
    // The gateway checks the certificate for the name it asks for. That is
    // stricter than a list of names, so a list is fine when it has it.
    if !v.subject_alt_names.is_empty()
        && !v
            .subject_alt_names
            .iter()
            .any(|n| n.kind == "Hostname" && n.hostname.as_deref() == Some(&v.hostname))
    {
        return Err(invalid(
            "validation.subjectAltNames without the hostname itself are not supported",
        ));
    }
    let ca = match (
        v.ca_certificate_refs.is_empty(),
        v.well_known_ca_certificates.as_deref(),
    ) {
        (true, Some("System")) => None,
        (true, Some(other)) => {
            return Err(invalid(&format!(
                "validation.wellKnownCACertificates: {other} is not supported"
            )));
        }
        (true, None) => {
            return Err(invalid(
                "validation needs caCertificateRefs or wellKnownCACertificates",
            ));
        }
        (false, Some(w)) if !w.is_empty() => {
            return Err(invalid(
                "validation takes caCertificateRefs or wellKnownCACertificates, not both",
            ));
        }
        (false, _) => {
            let mut pem = String::new();
            for r in &v.ca_certificate_refs {
                if r.group.as_deref().is_some_and(|g| !g.is_empty())
                    || r.kind.as_deref() != Some("ConfigMap")
                {
                    return Err((
                        true,
                        "InvalidKind",
                        format!("caCertificateRefs: '{}' is not a ConfigMap", r.name),
                    ));
                }
                let key = (p.meta.namespace.clone(), r.name.clone());
                let Some(one) = c.authorities.get(&key) else {
                    return Err((
                        true,
                        "InvalidCACertificateRef",
                        format!(
                            "ConfigMap '{}' is missing or its ca.crt holds no usable certificates",
                            r.name
                        ),
                    ));
                };
                pem.push_str(one.trim_end());
                pem.push('\n');
            }
            if pem.len() > gc::MAX_UPSTREAM_CA_BYTES {
                return Err(invalid("the certificates of the authorities are too large"));
            }
            Some(pem)
        }
    };
    Ok(gc::UpstreamTls {
        ca,
        server_name: Some(v.hostname.clone()),
        pins: Vec::new(),
        client_certificate: None,
    })
}

/// How a Service port is reached, and every policy that had a say in it
/// (the one chosen first).
pub(crate) fn tls_for(
    c: &Cluster,
    ns: &str,
    service: &str,
    port: &str,
) -> (BackendTls, Vec<(Key, bool)>) {
    let list = policies(c, ns, service, port);
    let say = list
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.meta.namespace.clone(), p.meta.name.clone()), i == 0))
        .collect();
    let how = match list.first() {
        None => BackendTls::None,
        Some(p) => match read(c, p) {
            Ok(tls) => BackendTls::Tls(tls),
            Err((_, _, why)) => BackendTls::Refused(format!(
                "BackendTLSPolicy '{}' of Service {ns}/{service} cannot be followed: {why}",
                p.meta.name
            )),
        },
    };
    (how, say)
}

/// The status of every policy that was looked at.
pub(crate) fn statuses(c: &Cluster, used: BTreeMap<Key, Used>) -> BTreeMap<Key, PolicyStatus> {
    let mut out = BTreeMap::new();
    for p in &c.backend_tls {
        let key = (p.meta.namespace.clone(), p.meta.name.clone());
        let Some(u) = used.get(&key) else { continue };
        let conditions = match (u.chosen, read(c, p)) {
            (false, _) => vec![cond(
                "Accepted",
                false,
                "Conflicted",
                "another BackendTLSPolicy for the same Service counts",
            )],
            (true, Ok(_)) => vec![
                cond("Accepted", true, "Accepted", ""),
                cond("ResolvedRefs", true, "ResolvedRefs", ""),
            ],
            (true, Err((true, reason, why))) => vec![
                cond("Accepted", false, "NoValidCACertificate", why.clone()),
                cond("ResolvedRefs", false, reason, why),
            ],
            (true, Err((false, reason, why))) => vec![cond("Accepted", false, reason, why)],
        };
        out.insert(
            key,
            PolicyStatus {
                gateways: u.gateways.iter().take(MAX_ANCESTORS).cloned().collect(),
                conditions,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_are_read_as_the_api_writes_them() {
        for (s, ms) in [
            ("0s", 0),
            ("500ms", 500),
            ("10s", 10_000),
            ("1h30m", 5_400_000),
            ("1h2m3s4ms", 3_723_004),
            ("99999h", 359_996_400_000),
        ] {
            assert_eq!(duration_ms(s), Some(ms), "{s}");
        }
        for s in [
            "",
            "5",
            "s",
            "-1s",
            "1.5s",
            "100000s",
            "1d",
            "1s1s1s1s1s",
            "1 s",
            "1s ",
            "1µs",
        ] {
            assert_eq!(duration_ms(s), None, "{s:?}");
        }
    }

    #[test]
    fn the_longer_limit_gives_way_and_none_is_left_at_its_default() {
        let of = |request: Option<&str>, backend: Option<&str>| {
            let mut t = gc::UpstreamTimeouts::default();
            Times::of(
                0,
                Some(&HttpTimeouts {
                    request: request.map(str::to_owned),
                    backend_request: backend.map(str::to_owned),
                }),
            )
            .expect("times")
            .apply(&mut t);
            (t.total_ms, t.response_header_ms, t.connect_ms)
        };
        let d = gc::UpstreamTimeouts::default();
        assert_eq!(of(None, None), (0, d.response_header_ms, d.connect_ms));
        assert_eq!(of(Some("10m"), None), (600_000, 600_000, d.connect_ms));
        assert_eq!(of(Some("2s"), Some("500ms")), (2_000, 500, 500));
        assert_eq!(of(Some("0s"), None), (0, LONGEST, d.connect_ms));
        assert_eq!(of(None, Some("0s")), (0, LONGEST, d.connect_ms));
        let bad = |v: &str| {
            Times::of(
                0,
                Some(&HttpTimeouts {
                    request: Some(v.into()),
                    backend_request: None,
                }),
            )
            .is_err()
        };
        assert!(bad("5ms") && bad("2h") && bad("soon"));
    }
}
