//! Breached-password check: is a password in a public corpus of leaked
//! passwords (NIST SP 800-63B §3.1.1.2)?
//!
//! It asks a k-anonymity range service, by default Have I Been Pwned's
//! Pwned Passwords API: only the first five hex digits of the password's
//! SHA-1 leave the machine, the service answers with every suffix it knows
//! under that prefix (padded with fake ones, `Add-Padding`), and the match
//! is made here. The password, its full hash and the answer are never
//! logged. A self-hosted mirror can be named instead, or the check turned
//! off for servers without outbound access.
//!
//! When the service cannot be reached the password is judged on the local
//! rules alone; the caller logs and audits that ([`Verdict::Unavailable`]).

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::outbound::{self, Endpoint};

/// Have I Been Pwned's range endpoint.
pub const DEFAULT_URL: &str = "https://api.pwnedpasswords.com/range/";

/// The whole exchange (connect, TLS, answer).
const TIMEOUT: Duration = Duration::from_secs(5);
/// A padded answer is about 30 KiB; anything far larger is refused.
const MAX_BODY: usize = 2 << 20;

/// The answer for one password.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The check is turned off.
    Off,
    /// Not in the corpus.
    Clean,
    /// In the corpus this many times.
    Seen(u64),
    /// The service could not be asked or gave no usable answer.
    Unavailable(String),
}

/// The configured check.
#[derive(Clone)]
pub struct Breach {
    endpoint: Option<Endpoint>,
    tls: Arc<ClientConfig>,
}

impl std::fmt::Debug for Breach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

impl Breach {
    /// No check (tests, servers without outbound access).
    pub fn off() -> Self {
        Self {
            endpoint: None,
            tls: Arc::new(outbound::client_config()),
        }
    }

    /// `off`, or the range endpoint's URL (`https://…/range/`). Plain
    /// `http://` only to a service on this machine.
    pub fn new(url: &str) -> Result<Self, String> {
        let url = url.trim();
        if url.eq_ignore_ascii_case("off") {
            return Ok(Self::off());
        }
        Ok(Self {
            endpoint: Some(outbound::parse(url, "--breached-passwords")?),
            tls: Arc::new(outbound::client_config()),
        })
    }

    pub fn enabled(&self) -> bool {
        self.endpoint.is_some()
    }

    /// For logs: where it asks (never a password or hash).
    pub fn describe(&self) -> String {
        match &self.endpoint {
            None => "off".into(),
            Some(e) => e.to_string(),
        }
    }

    /// The password's SHA-1 in upper-case hex (what the corpus holds).
    /// Wiped when dropped.
    pub fn digest(password: &str) -> Zeroizing<String> {
        let d = Sha1::digest(password.as_bytes());
        Zeroizing::new(hex::encode_upper(d))
    }

    pub async fn check(&self, password: &str) -> Verdict {
        if !self.enabled() {
            return Verdict::Off;
        }
        self.check_digest(&Self::digest(password)).await
    }

    /// Asks about a digest from [`Breach::digest`]; only its first five
    /// digits are sent.
    pub async fn check_digest(&self, digest: &str) -> Verdict {
        let Some(e) = &self.endpoint else {
            return Verdict::Off;
        };
        if digest.len() != 40 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Verdict::Unavailable("internal: not a SHA-1 digest".into());
        }
        let (prefix, suffix) = digest.split_at(5);
        let padding = [("add-padding", "true")];
        let body = match outbound::get(e, &self.tls, prefix, &padding, MAX_BODY, TIMEOUT).await {
            Ok(b) => b,
            Err(why) => return Verdict::Unavailable(why),
        };
        let Ok(text) = std::str::from_utf8(&body) else {
            return Verdict::Unavailable("the answer is not text".into());
        };
        match count_in(text, suffix) {
            Ok(0) => Verdict::Clean,
            Ok(n) => Verdict::Seen(n),
            Err(why) => Verdict::Unavailable(why),
        }
    }
}

/// How often `suffix` occurs in a range answer (`SUFFIX:COUNT` lines);
/// padding lines carry 0. An answer with no valid line is an error, not a
/// clean bill.
fn count_in(text: &str, suffix: &str) -> Result<u64, String> {
    let mut lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((s, c)) = line.split_once(':') else {
            return Err("the answer is not a range list".into());
        };
        let Ok(n) = c.trim().parse::<u64>() else {
            return Err("the answer is not a range list".into());
        };
        if s.len() != 35 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the answer is not a range list".into());
        }
        lines += 1;
        if s.eq_ignore_ascii_case(suffix) {
            return Ok(n);
        }
    }
    if lines == 0 {
        return Err("the answer is empty".into());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_is_upper_case_sha1() {
        // SHA-1("password"), as published by the corpus.
        assert_eq!(
            Breach::digest("password").as_str(),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
    }

    #[test]
    fn counts_come_from_the_matching_line_and_padding_is_zero() {
        let answer = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
                      0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n";
        assert_eq!(
            count_in(answer, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Ok(9545824)
        );
        assert_eq!(
            count_in(answer, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"),
            Ok(9545824)
        );
        assert_eq!(
            count_in(answer, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            Ok(0)
        );
        assert_eq!(
            count_in(answer, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            Ok(0)
        );
    }

    #[test]
    fn a_broken_or_empty_answer_is_not_a_clean_bill() {
        let s = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        assert!(count_in("", s).is_err());
        assert!(count_in("<html>blocked</html>", s).is_err());
        assert!(count_in("ABC:1", s).is_err());
        assert!(count_in("1E4C9B93F3F0682250B6CF8331B7EE68FD8:many", s).is_err());
    }

    #[test]
    fn urls_are_strict() {
        assert!(Breach::new("off").is_ok_and(|b| !b.enabled()));
        let b = Breach::new(DEFAULT_URL).expect("default");
        assert_eq!(b.describe(), "https://api.pwnedpasswords.com:443/range/");
        assert_eq!(
            Breach::new("http://127.0.0.1:8080/range")
                .expect("loopback")
                .describe(),
            "http://127.0.0.1:8080/range/"
        );
        assert!(Breach::new("http://[::1]:81/r/").is_ok());
        for bad in [
            "http://hibp.example.com/range/",
            "https://user:pw@api.example.com/range/",
            "https://api.example.com/range/?x=1",
            "https://api.example.com/%h/",
            "https://api.example.com/$HOME/",
            "https://api.example.com/a b/",
            "https://api.example.com:0/range/",
            "https://api.example.com:99999/",
            "ftp://api.example.com/",
            "https:///range/",
            "https://[::1/range/",
            "",
        ] {
            assert!(Breach::new(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn off_never_asks() {
        assert_eq!(Breach::off().check("password").await, Verdict::Off);
    }

    #[tokio::test]
    async fn an_unreachable_service_is_reported_not_passed() {
        // A loopback port nobody listens on.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        let b = Breach::new(&format!("http://127.0.0.1:{port}/range/")).expect("url");
        assert!(matches!(b.check("password").await, Verdict::Unavailable(_)));
    }
}
