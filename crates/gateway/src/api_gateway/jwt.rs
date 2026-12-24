//! JWS compact tokens (RFC 7515) with public-key signatures, checked as
//! JWTs (RFC 7519): parsing is strict and bounded, signatures are verified
//! by `ring` before any claim is read, and the claims are checked against
//! the provider's issuer, audiences and the clock.
//!
//! What is refused outright: anything but three base64url (no padding)
//! segments, tokens over [`MAX_TOKEN_LEN`], `alg` values the provider does
//! not list (HMAC and `none` cannot be listed), a `crit` header, and a key
//! whose type or own `alg` does not match the token's `alg` (no confusion
//! between key families). `jku`, `x5u`, `jwk` and `x5c` headers are never
//! used: keys come only from the provider's JWKS.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ployrix_gateway_config::api_gateway::JwtAlgorithm;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;

/// Longest token accepted (header, claims and signature together).
pub const MAX_TOKEN_LEN: usize = 8 * 1024;
/// Longest decoded protected header.
const MAX_HEADER_BYTES: usize = 1_024;
/// Longest `kid`.
pub const MAX_KID_LEN: usize = 256;
/// Scopes read from one token.
const MAX_TOKEN_SCOPES: usize = 64;
/// Groups read from one token, and the longest name.
pub const MAX_TOKEN_GROUPS: usize = 256;
const MAX_GROUP_LEN: usize = 256;
/// Audiences read from one token.
const MAX_TOKEN_AUDIENCES: usize = 32;

/// Why a token was refused. Never carries the token or a claim value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    /// `alg` is not one of the provider's algorithms.
    Algorithm,
    /// No key of the JWKS fits the token's `kid` and `alg`.
    UnknownKey,
    Signature,
    Issuer,
    Audience,
    Expired,
    NotYetValid,
    IssuedInFuture,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Algorithm => "algorithm",
            Self::UnknownKey => "unknown_key",
            Self::Signature => "signature",
            Self::Issuer => "issuer",
            Self::Audience => "audience",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::IssuedInFuture => "issued_in_future",
        }
    }
}

/// The public part of a key from a JWKS.
#[derive(Clone, PartialEq, Eq)]
pub enum KeyMaterial {
    /// Big-endian modulus and exponent without leading zeros.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// An uncompressed point (`04 || x || y`).
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519(Vec<u8>),
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rsa { .. } => "Rsa",
            Self::P256(_) => "P256",
            Self::P384(_) => "P384",
            Self::Ed25519(_) => "Ed25519",
        })
    }
}

/// One key of a JWKS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    pub kid: Option<String>,
    /// The key's own `alg`, when the JWKS says.
    pub alg: Option<JwtAlgorithm>,
    pub material: KeyMaterial,
}

impl Jwk {
    /// Whether this key may verify a token signed with `alg`: the key's
    /// type must be the algorithm's family, and the key's own `alg`, if
    /// any, must be `alg` exactly.
    pub fn fits(&self, alg: JwtAlgorithm) -> bool {
        use JwtAlgorithm::*;
        let family = matches!(
            (&self.material, alg),
            (
                KeyMaterial::Rsa { .. },
                RS256 | RS384 | RS512 | PS256 | PS384 | PS512
            ) | (KeyMaterial::P256(_), ES256)
                | (KeyMaterial::P384(_), ES384)
                | (KeyMaterial::Ed25519(_), EdDSA)
        );
        family && self.alg.is_none_or(|a| a == alg)
    }

    /// Verifies `signature` over `message` with this key and `alg`.
    pub fn verify(&self, alg: JwtAlgorithm, message: &[u8], sig: &[u8]) -> bool {
        use JwtAlgorithm::*;
        if !self.fits(alg) {
            return false;
        }
        match &self.material {
            KeyMaterial::Rsa { n, e } => {
                let params = match alg {
                    RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    PS256 => &signature::RSA_PSS_2048_8192_SHA256,
                    PS384 => &signature::RSA_PSS_2048_8192_SHA384,
                    PS512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(params, message, sig)
                    .is_ok()
            }
            KeyMaterial::P256(point) => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, sig)
                    .is_ok()
            }
            KeyMaterial::P384(point) => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                    .verify(message, sig)
                    .is_ok()
            }
            KeyMaterial::Ed25519(x) => UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(message, sig)
                .is_ok(),
        }
    }
}

/// Strict base64url without padding (no trailing bits, no `=`).
pub fn b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    /// Any `crit` refuses the token: no extension is understood.
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// A token split and decoded, its signature not yet checked.
#[derive(Debug)]
pub struct Parsed<'a> {
    pub alg: JwtAlgorithm,
    pub kid: Option<String>,
    /// `header.payload`, what the signature covers.
    pub signing_input: &'a [u8],
    pub signature: Vec<u8>,
    payload: &'a str,
}

/// Splits and decodes a compact JWS, checking its header against the
/// algorithms the provider accepts.
pub fn parse<'a>(token: &'a str, allowed: &[JwtAlgorithm]) -> Result<Parsed<'a>, Refusal> {
    parse_up_to(token, allowed, MAX_TOKEN_LEN)
}

/// [`parse`] for a token of at most `longest` bytes, for one that did not
/// come with a request.
pub fn parse_up_to<'a>(
    token: &'a str,
    allowed: &[JwtAlgorithm],
    longest: usize,
) -> Result<Parsed<'a>, Refusal> {
    if token.is_empty() || token.len() > longest || !token.is_ascii() {
        return Err(Refusal::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    if h.is_empty() || p.is_empty() || s.is_empty() || h.len() > MAX_HEADER_BYTES * 4 / 3 + 4 {
        return Err(Refusal::Malformed);
    }
    let header_json = b64url(h).ok_or(Refusal::Malformed)?;
    let header: Header = serde_json::from_slice(&header_json).map_err(|_| Refusal::Malformed)?;
    if header.crit.is_some() {
        return Err(Refusal::Malformed);
    }
    if header
        .kid
        .as_ref()
        .is_some_and(|k| k.is_empty() || k.len() > MAX_KID_LEN)
    {
        return Err(Refusal::Malformed);
    }
    let alg = JwtAlgorithm::parse(&header.alg)
        .filter(|a| allowed.contains(a))
        .ok_or(Refusal::Algorithm)?;
    let signature = b64url(s).ok_or(Refusal::Malformed)?;
    // Checked for shape now; decoded after the signature.
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Refusal::Malformed);
    }
    Ok(Parsed {
        alg,
        kid: header.kid,
        signing_input: &token.as_bytes()[..h.len() + 1 + p.len()],
        signature,
        payload: p,
    })
}

/// What a provider requires of a token's claims.
#[derive(Debug, Clone)]
pub struct ClaimRules {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub leeway: u64,
    pub consumer_claim: String,
    pub scope_claim: String,
    /// Where an ID token names the user's groups: a claim, or a path into
    /// one (`realm_access.roles`).
    pub groups_claim: Option<String>,
}

/// What a verified token says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verified {
    /// The provider's `consumer_claim`, when it is a string.
    pub subject: Option<String>,
    pub scopes: Vec<String>,
    /// The groups of `groups_claim`; `None` when the token has no such
    /// claim.
    pub groups: Option<Vec<String>>,
    /// `nonce` (OpenID Connect ID tokens), when a string of at most 256
    /// bytes.
    pub nonce: Option<String>,
    /// `email`, when a string of at most 256 bytes.
    pub email: Option<String>,
    /// `email_verified` is the boolean `true` (a string `"true"` is not).
    pub email_verified: bool,
    /// `azp` (OpenID Connect ID tokens): the string, or an empty one when
    /// the claim is there but no string of at most 256 bytes.
    pub azp: Option<String>,
    /// How many values `aud` has (1 for a string).
    pub audiences: usize,
    /// `exp` in whole seconds.
    pub exp: u64,
}

/// The value of `name`: the claim of that name (which may hold dots, as in
/// `https://example.com/groups`), or else the one a dotted path leads to.
fn claim_at<'a>(
    claims: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<&'a serde_json::Value> {
    if let Some(v) = claims.get(name) {
        return Some(v);
    }
    let (first, rest) = name.split_once('.')?;
    claims
        .get(first)?
        .as_object()
        .and_then(|m| claim_at(m, rest))
}

/// Group names: a list of texts, or one text that is one name.
fn group_names(v: &serde_json::Value) -> Vec<String> {
    let one = std::slice::from_ref(v);
    let list = v.as_array().map_or(one, Vec::as_slice);
    if list.len() > MAX_TOKEN_GROUPS {
        tracing::warn!(
            groups = list.len(),
            read = MAX_TOKEN_GROUPS,
            "an ID token names more groups than are read"
        );
    }
    list.iter()
        .take(MAX_TOKEN_GROUPS)
        .filter_map(|v| v.as_str())
        .filter(|g| !g.is_empty() && g.len() <= MAX_GROUP_LEN)
        .map(str::to_owned)
        .collect()
}

fn numeric_date(v: &serde_json::Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

impl Parsed<'_> {
    /// The claims, checked at `now` (unix seconds). Call only after the
    /// signature verified.
    pub fn claims(&self, rules: &ClaimRules, now: u64) -> Result<Verified, Refusal> {
        let raw = b64url(self.payload).ok_or(Refusal::Malformed)?;
        let claims: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&raw).map_err(|_| Refusal::Malformed)?;
        if claims.get("iss").and_then(|v| v.as_str()) != Some(rules.issuer.as_str()) {
            return Err(Refusal::Issuer);
        }
        let aud_ok = match claims.get("aud") {
            Some(serde_json::Value::String(a)) => rules.audiences.iter().any(|x| x == a),
            Some(serde_json::Value::Array(list)) if list.len() <= MAX_TOKEN_AUDIENCES => list
                .iter()
                .filter_map(|v| v.as_str())
                .any(|a| rules.audiences.iter().any(|x| x == a)),
            _ => false,
        };
        if !aud_ok {
            return Err(Refusal::Audience);
        }
        let audiences = match claims.get("aud") {
            Some(serde_json::Value::Array(list)) => list.len(),
            _ => 1,
        };
        #[allow(clippy::cast_precision_loss)]
        let (now, leeway) = (now as f64, rules.leeway as f64);
        let exp = claims
            .get("exp")
            .and_then(numeric_date)
            .ok_or(Refusal::Expired)?;
        if now >= exp + leeway {
            return Err(Refusal::Expired);
        }
        if let Some(nbf) = claims.get("nbf") {
            let nbf = numeric_date(nbf).ok_or(Refusal::Malformed)?;
            if now + leeway < nbf {
                return Err(Refusal::NotYetValid);
            }
        }
        if let Some(iat) = claims.get("iat") {
            let iat = numeric_date(iat).ok_or(Refusal::Malformed)?;
            if iat > now + leeway {
                return Err(Refusal::IssuedInFuture);
            }
        }
        let subject = claims
            .get(&rules.consumer_claim)
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let scopes = match claims.get(&rules.scope_claim) {
            Some(serde_json::Value::String(s)) => s
                .split_ascii_whitespace()
                .take(MAX_TOKEN_SCOPES)
                .map(str::to_owned)
                .collect(),
            Some(serde_json::Value::Array(list)) => list
                .iter()
                .filter_map(|v| v.as_str())
                .take(MAX_TOKEN_SCOPES)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        let short = |k: &str| {
            claims
                .get(k)
                .and_then(|v| v.as_str())
                .filter(|s| s.len() <= 256)
                .map(str::to_owned)
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let exp = exp.max(0.0) as u64;
        Ok(Verified {
            subject,
            scopes,
            groups: rules
                .groups_claim
                .as_deref()
                .and_then(|c| claim_at(&claims, c))
                .map(group_names),
            nonce: short("nonce"),
            email: short("email"),
            email_verified: claims.get("email_verified") == Some(&serde_json::Value::Bool(true)),
            azp: claims.get("azp").map(|v| {
                v.as_str()
                    .filter(|s| s.len() <= 256)
                    .unwrap_or("")
                    .to_owned()
            }),
            audiences,
            exp,
        })
    }
}

/// Reads one key of a JWKS; `None` for keys that are not usable for
/// signatures here (symmetric, unknown types or curves, `use` other than
/// `sig`, malformed).
pub fn jwk_from_json(v: &serde_json::Value) -> Option<Jwk> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str());
    if s("use").is_some_and(|u| u != "sig") {
        return None;
    }
    if let Some(ops) = v.get("key_ops") {
        let ops = ops.as_array()?;
        if !ops.iter().any(|o| o.as_str() == Some("verify")) {
            return None;
        }
    }
    let kid = match v.get("kid") {
        None => None,
        Some(k) => {
            let k = k.as_str()?;
            if k.is_empty() || k.len() > MAX_KID_LEN {
                return None;
            }
            Some(k.to_owned())
        }
    };
    let alg = match s("alg") {
        None => None,
        // A key for an algorithm not offered here (HS256, RSA-OAEP, ...)
        // is not a key this gateway can use.
        Some(a) => Some(JwtAlgorithm::parse(a)?),
    };
    let fixed = |k: &str, len: usize| b64url(s(k)?).filter(|b| b.len() == len);
    let material = match s("kty")? {
        "RSA" => {
            let strip = |b: Vec<u8>| -> Vec<u8> {
                let zeros = b.iter().take_while(|x| **x == 0).count();
                b[zeros..].to_vec()
            };
            let n = strip(b64url(s("n")?)?);
            let e = strip(b64url(s("e")?)?);
            // 2048 to 8192 bits, as ring accepts; a small exponent.
            if !(256..=1024).contains(&n.len()) || e.is_empty() || e.len() > 4 {
                return None;
            }
            KeyMaterial::Rsa { n, e }
        }
        "EC" => {
            let (len, p256) = match s("crv")? {
                "P-256" => (32, true),
                "P-384" => (48, false),
                _ => return None,
            };
            let (x, y) = (fixed("x", len)?, fixed("y", len)?);
            let mut point = Vec::with_capacity(1 + 2 * len);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            if p256 {
                KeyMaterial::P256(point)
            } else {
                KeyMaterial::P384(point)
            }
        }
        "OKP" => {
            if s("crv")? != "Ed25519" {
                return None;
            }
            KeyMaterial::Ed25519(fixed("x", 32)?)
        }
        _ => return None,
    };
    let jwk = Jwk { kid, alg, material };
    // A key whose own `alg` is of another family is unusable.
    if let Some(a) = jwk.alg
        && !jwk.fits(a)
    {
        return None;
    }
    Some(jwk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use JwtAlgorithm::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use proptest::prelude::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn enc(v: &serde_json::Value) -> String {
        B64.encode(serde_json::to_vec(v).unwrap())
    }

    fn rules() -> ClaimRules {
        ClaimRules {
            issuer: "https://idp.test".into(),
            audiences: vec!["api".into()],
            leeway: 30,
            consumer_claim: "sub".into(),
            scope_claim: "scope".into(),
            groups_claim: None,
        }
    }

    fn es256() -> (EcdsaKeyPair, Jwk) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let jwk = Jwk {
            kid: Some("k1".into()),
            alg: None,
            material: KeyMaterial::P256(kp.public_key().as_ref().to_vec()),
        };
        (kp, jwk)
    }

    fn sign_es256(
        kp: &EcdsaKeyPair,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> String {
        let input = format!("{}.{}", enc(header), enc(claims));
        let sig = kp.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", B64.encode(sig.as_ref()))
    }

    fn good_claims() -> serde_json::Value {
        serde_json::json!({"iss": "https://idp.test", "aud": ["other", "api"], "exp": 2_000_000_000u64,
            "nbf": 1_000, "iat": 1_000, "sub": "svc-1", "scope": "read write"})
    }

    #[test]
    fn a_good_token_verifies_and_yields_subject_and_scopes() {
        let (kp, jwk) = es256();
        let t = sign_es256(
            &kp,
            &serde_json::json!({"alg": "ES256", "kid": "k1", "typ": "JWT"}),
            &good_claims(),
        );
        let p = parse(&t, &[ES256]).unwrap();
        assert_eq!(p.kid.as_deref(), Some("k1"));
        assert!(jwk.verify(p.alg, p.signing_input, &p.signature));
        let v = p.claims(&rules(), 1_700_000_000).unwrap();
        assert_eq!(v.subject.as_deref(), Some("svc-1"));
        assert_eq!(v.scopes, ["read", "write"]);
    }

    #[test]
    fn claims_are_checked() {
        let (kp, _) = es256();
        let check = |claims: serde_json::Value, now: u64| {
            let t = sign_es256(&kp, &serde_json::json!({"alg": "ES256"}), &claims);
            parse(&t, &[ES256]).unwrap().claims(&rules(), now)
        };
        let mut c = good_claims();
        c["iss"] = "https://evil.test".into();
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::Issuer));
        let mut c = good_claims();
        c["aud"] = "web".into();
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::Audience));
        let mut c = good_claims();
        c.as_object_mut().unwrap().remove("aud");
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::Audience));
        // exp: within the leeway passes, past it fails, missing fails.
        let mut c = good_claims();
        c["exp"] = 1_700_000_000u64.into();
        assert!(check(c.clone(), 1_700_000_029).is_ok());
        assert_eq!(check(c, 1_700_000_030), Err(Refusal::Expired));
        let mut c = good_claims();
        c.as_object_mut().unwrap().remove("exp");
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::Expired));
        let mut c = good_claims();
        c["nbf"] = 1_700_000_100u64.into();
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::NotYetValid));
        let mut c = good_claims();
        c["iat"] = 1_700_000_100u64.into();
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::IssuedInFuture));
        let mut c = good_claims();
        c["exp"] = "never".into();
        assert_eq!(check(c, 1_700_000_000), Err(Refusal::Expired));
        // scp as an array.
        let mut c = good_claims();
        c.as_object_mut().unwrap().remove("scope");
        c["scope"] = serde_json::json!(["a", "b", 3]);
        assert_eq!(check(c, 1_700_000_000).unwrap().scopes, ["a", "b"]);
    }

    #[test]
    fn none_hmac_and_unlisted_algorithms_are_refused() {
        let claims = enc(&good_claims());
        for alg in ["none", "None", "HS256", "HS512", "RS256", "es256", ""] {
            let t = format!("{}.{claims}.c2ln", enc(&serde_json::json!({"alg": alg})));
            assert_eq!(
                parse(&t, &[ES256]).unwrap_err(),
                Refusal::Algorithm,
                "{alg}"
            );
        }
        // An empty signature segment (alg none style) is malformed.
        let t = format!("{}.{claims}.", enc(&serde_json::json!({"alg": "ES256"})));
        assert_eq!(parse(&t, &[ES256]).unwrap_err(), Refusal::Malformed);
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let h = enc(&serde_json::json!({"alg": "ES256"}));
        let crit = enc(&serde_json::json!({"alg": "ES256", "crit": ["b64"]}));
        let c = enc(&good_claims());
        for t in [
            String::new(),
            "a.b".into(),
            "a.b.c.d".into(),
            format!("{h}.{c}.sig=="),
            format!("{h}=.{c}.c2ln"),
            format!("{h}.{c}+.c2ln"),
            format!("{crit}.{c}.c2ln"),
            format!("{}.{c}.c2ln", B64.encode(b"not json")),
            format!("{h}.{c}.{}", "A".repeat(MAX_TOKEN_LEN)),
            format!(
                "{}.{c}.c2ln",
                enc(&serde_json::json!({"alg": "ES256", "kid": ""}))
            ),
        ] {
            assert_eq!(
                parse(&t, &[ES256]).unwrap_err(),
                Refusal::Malformed,
                "{t:.60}"
            );
        }
    }

    #[test]
    fn keys_only_verify_their_own_family() {
        let (kp, jwk) = es256();
        let t = sign_es256(&kp, &serde_json::json!({"alg": "ES256"}), &good_claims());
        let p = parse(&t, &[ES256]).unwrap();
        // Same key bytes declared as Ed25519, or with another `alg`.
        let mut other = jwk.clone();
        other.alg = Some(ES384);
        assert!(!other.fits(ES256));
        assert!(!other.verify(ES256, p.signing_input, &p.signature));
        assert!(!jwk.fits(RS256) && !jwk.fits(EdDSA));
        // A tampered payload fails.
        let mut bad = p.signing_input.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!jwk.verify(ES256, &bad, &p.signature));
    }

    #[test]
    fn ed25519_tokens_verify() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let jwk = jwk_from_json(&serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "x": B64.encode(kp.public_key().as_ref()), "kid": "e"
        }))
        .unwrap();
        let input = format!(
            "{}.{}",
            enc(&serde_json::json!({"alg": "EdDSA", "kid": "e"})),
            enc(&good_claims())
        );
        let t = format!("{input}.{}", B64.encode(kp.sign(input.as_bytes()).as_ref()));
        let p = parse(&t, &[EdDSA]).unwrap();
        assert!(jwk.verify(EdDSA, p.signing_input, &p.signature));
    }

    #[test]
    fn jwks_entries_are_read_strictly() {
        let x = B64.encode([1u8; 32]);
        let y = B64.encode([2u8; 32]);
        let ec = serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": "a"});
        assert!(
            matches!(jwk_from_json(&ec).unwrap().material, KeyMaterial::P256(ref p) if p.len() == 65)
        );
        for bad in [
            serde_json::json!({"kty": "oct", "k": "c2VjcmV0", "alg": "HS256"}),
            serde_json::json!({"kty": "EC", "crv": "P-521", "x": x, "y": y}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "use": "enc"}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "alg": "RS256"}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "alg": "HS256"}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "key_ops": ["encrypt"]}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": B64.encode([1u8; 31]), "y": y}),
            serde_json::json!({"kty": "RSA", "n": B64.encode([1u8; 128]), "e": "AQAB"}),
            serde_json::json!({"kty": "OKP", "crv": "X25519", "x": x}),
        ] {
            assert_eq!(jwk_from_json(&bad), None, "{bad}");
        }
    }

    proptest! {
        #[test]
        fn parsing_never_panics(s in ".{0,300}", dots in "[A-Za-z0-9_.=-]{0,400}") {
            let _ = parse(&s, &JwtAlgorithm::ALL);
            if let Ok(p) = parse(&dots, &JwtAlgorithm::ALL) {
                let _ = p.claims(&rules(), 0);
            }
        }

        #[test]
        fn jwk_reading_never_panics(kty in "(RSA|EC|OKP|oct)", crv in "(P-256|P-384|Ed25519|x)",
                                     x in "[A-Za-z0-9_-]{0,90}", n in "[A-Za-z0-9_-]{0,400}") {
            let _ = jwk_from_json(&serde_json::json!({"kty": kty, "crv": crv, "x": x, "y": x, "n": n, "e": "AQAB"}));
        }
    }
}
