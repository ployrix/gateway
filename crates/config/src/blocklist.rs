//! `blocklist`: clients no route answers (ADR G0021).

use crate::{ConfigError, GatewayConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const MAX_SOURCES: usize = 16;
pub const MAX_ADDRESSES: usize = 4_096;
pub const MAX_ASNS: usize = 1_024;

/// The Spamhaus DROP lists: networks run by, or taken over by, criminals.
pub const SPAMHAUS_DROP: &str = "spamhaus-drop";
const SPAMHAUS_URLS: [&str; 2] = [
    "https://www.spamhaus.org/drop/drop_v4.json",
    "https://www.spamhaus.org/drop/drop_v6.json",
];

/// Clients every route refuses with 403, and every `tcp` route by closing
/// the connection. The client is the one the routes' own address rules see.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Blocklist {
    /// Lists of addresses kept up to date by the gateway: `spamhaus-drop`,
    /// an `https://` address (fetched once a day) or the absolute path of a
    /// file (read again when it changes). One address or network a line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Addresses and networks of your own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Numbers of autonomous systems, the networks of one operator (needs
    /// `geoip.asn_database`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asns: Vec<u32>,
    /// Addresses and networks let through whatever the rest says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
}

/// One of [`Blocklist::sources`], read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Fetched together: one list in several parts.
    Urls(Vec<String>),
    File(PathBuf),
}

impl Source {
    pub fn parse(s: &str) -> Result<Self, String> {
        if s == SPAMHAUS_DROP {
            return Ok(Self::Urls(SPAMHAUS_URLS.map(str::to_owned).to_vec()));
        }
        if s.starts_with("https://") {
            crate::api_gateway::check_https_url(s)?;
            return Ok(Self::Urls(vec![s.to_owned()]));
        }
        let p = Path::new(s);
        if !p.is_absolute() || s.len() > 1_024 || s.contains('\0') {
            return Err(format!(
                "must be \"{SPAMHAUS_DROP}\", an https:// address or an absolute path"
            ));
        }
        Ok(Self::File(p.to_path_buf()))
    }
}

/// A source as it may be shown and logged: an address without its query,
/// where keys to a list are given.
pub fn shown(source: &str) -> std::borrow::Cow<'_, str> {
    match source.split_once('?') {
        Some((address, _)) if source.starts_with("https://") => format!("{address}?…").into(),
        _ => source.into(),
    }
}

pub(crate) fn validate(c: &GatewayConfig, errors: &mut Vec<ConfigError>) {
    let Some(b) = &c.blocklist else { return };
    let mut err = |path: String, message: String| errors.push(ConfigError { path, message });
    if b.sources.is_empty() && b.addresses.is_empty() && b.asns.is_empty() {
        err(
            "blocklist".into(),
            "needs at least one of sources, addresses or asns".into(),
        );
    }
    let mut seen = BTreeSet::new();
    for (i, s) in b.sources.iter().enumerate() {
        let at = format!("blocklist.sources[{i}]");
        if let Err(e) = Source::parse(s) {
            err(at, e);
        } else if !seen.insert(s) {
            err(at, "duplicate".into());
        }
    }
    for (name, n, max) in [
        ("sources", b.sources.len(), MAX_SOURCES),
        ("addresses", b.addresses.len(), MAX_ADDRESSES),
        ("asns", b.asns.len(), MAX_ASNS),
        ("except", b.except.len(), MAX_ADDRESSES),
    ] {
        if n > max {
            err(
                format!("blocklist.{name}"),
                format!("more than {max} entries"),
            );
        }
    }
    for (name, list) in [("addresses", &b.addresses), ("except", &b.except)] {
        for (i, a) in list.iter().enumerate() {
            if let Err(e) = crate::parse_cidr(a) {
                err(format!("blocklist.{name}[{i}]"), e);
            }
        }
    }
    if let Some(i) = b.asns.iter().position(|n| *n == 0) {
        err(format!("blocklist.asns[{i}]"), "must not be 0".into());
    }
}
