//! Time-based one-time passwords (RFC 6238: HMAC-SHA1, 30-second steps,
//! 6 digits, which every authenticator app supports) and recovery codes.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::{SecurityError, constant_time_eq, token_hash};

pub const SECRET_LEN: usize = 20;
pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Steps accepted on either side of now, for clock drift.
const DRIFT: i64 = 1;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn new_secret() -> Result<[u8; SECRET_LEN], SecurityError> {
    let mut s = [0u8; SECRET_LEN];
    getrandom::fill(&mut s).map_err(|_| SecurityError::Rng)?;
    Ok(s)
}

/// RFC 4648 base32 without padding (what authenticator apps expect).
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The code for time step `step` (RFC 4226 dynamic truncation).
pub fn code_at(secret: &[u8], step: i64) -> u32 {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = usize::from(h[h.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 10u32.pow(DIGITS)
}

pub fn step_at(unix: i64) -> i64 {
    unix.div_euclid(STEP_SECS)
}

/// The time step whose code `code` is (allowing one step of drift either
/// way), or `None`. Spaces in the input are ignored. The caller must still
/// refuse steps it already accepted, so a code works only once.
pub fn verify(secret: &[u8], code: &str, now_unix: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(now_unix);
    // Check every candidate so timing does not depend on which matched.
    let mut found = None;
    for step in now - DRIFT..=now + DRIFT {
        let want = format!("{:0width$}", code_at(secret, step), width = DIGITS as usize);
        if constant_time_eq(want.as_bytes(), code.as_bytes()) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `otpauth://` link that authenticator apps import (usually as a QR code).
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        pct(issuer),
        pct(account),
        base32(secret),
        pct(issuer)
    )
}

/// The same link as short as it gets: what every app takes for granted
/// (SHA-1, 6 digits, 30 seconds) is left out and the issuer named once. Its
/// QR code is small enough for a terminal.
pub fn otpauth_uri_short(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}?secret={}&issuer={}",
        pct(account),
        base32(secret),
        pct(issuer)
    )
}

/// A recovery code: 10 base32 characters (50 bits), shown as `xxxxx-xxxxx`.
pub fn recovery_code() -> Result<String, SecurityError> {
    let mut b = [0u8; 7];
    getrandom::fill(&mut b).map_err(|_| SecurityError::Rng)?;
    let s = base32(&b)[..10].to_ascii_lowercase();
    Ok(format!("{}-{}", &s[..5], &s[5..]))
}

/// What is stored for a recovery code: its SHA-256 after normalizing case,
/// dashes and spaces, so `ABCDE FGHIJ` matches `abcde-fghij`.
pub fn recovery_code_hash(code: &str) -> String {
    let n: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    token_hash(&n)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 appendix B (8-digit values; we use the last 6 digits).
        for (t, eight) in [
            (59, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
        ] {
            assert_eq!(code_at(RFC_SECRET, step_at(t)), eight % 1_000_000, "{t}");
        }
    }

    #[test]
    fn verify_allows_one_step_of_drift_only() {
        let t = 1_234_567_890;
        let code = |s: i64| format!("{:06}", code_at(RFC_SECRET, s));
        let now = step_at(t);
        assert_eq!(verify(RFC_SECRET, &code(now), t), Some(now));
        assert_eq!(verify(RFC_SECRET, &code(now - 1), t), Some(now - 1));
        assert_eq!(verify(RFC_SECRET, &code(now + 1), t), Some(now + 1));
        assert_eq!(verify(RFC_SECRET, &code(now - 2), t), None);
        let spaced = format!("{} {}", &code(now)[..3], &code(now)[3..]);
        assert_eq!(verify(RFC_SECRET, &spaced, t), Some(now));
        for bad in ["", "12345", "1234567", "abcdef", "12345a"] {
            assert_eq!(verify(RFC_SECRET, bad, t), None, "{bad}");
        }
    }

    #[test]
    fn base32_matches_rfc4648() {
        for (raw, enc) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(raw.as_bytes()), enc);
        }
        assert_eq!(base32(RFC_SECRET), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn uri_and_recovery_codes() {
        let uri = otpauth_uri("Ployrix", "a b@example.com", RFC_SECRET);
        assert!(uri.starts_with("otpauth://totp/Ployrix:a%20b%40example.com?secret=GEZDGNBV"));
        assert!(uri.ends_with("&issuer=Ployrix&algorithm=SHA1&digits=6&period=30"));
        assert_eq!(
            otpauth_uri_short("Ployrix Gateway", "a@example.com", RFC_SECRET),
            "otpauth://totp/a%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Ployrix%20Gateway"
        );
        let c = recovery_code().unwrap();
        assert_eq!(c.len(), 11);
        assert_eq!(&c[5..6], "-");
        assert_ne!(c, recovery_code().unwrap());
        assert_eq!(
            recovery_code_hash(&c),
            recovery_code_hash(&c.to_uppercase().replace('-', " "))
        );
    }
}
