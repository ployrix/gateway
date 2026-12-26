//! Lookups for the `countries` and `asn` middlewares: the country of an
//! address, and the operator (AS number) of its network.
//!
//! The databases are MaxMind DB files (GeoLite2-Country, DB-IP Country Lite,
//! IPinfo country, or any city database that also carries the country;
//! GeoLite2-ASN, DB-IP ASN Lite, IPinfo ASN). They are read into memory when a configuration is applied (no memory map: a
//! file replaced or truncated underneath cannot fault the process) and
//! never touched on the request path except through lookups, which decode
//! only the code or the number, borrowed from the buffer.

use crate::metrics::Metrics;
use std::net::IpAddr;
use std::sync::Arc;

#[cfg(feature = "geoip")]
pub use real::{AsnDb, GeoDb, MAX_DATABASE_BYTES};

#[cfg(feature = "geoip")]
mod real {
    use super::code;
    use maxminddb::{PathElement, Reader};
    use std::net::IpAddr;
    use std::path::Path;

    /// Largest database file accepted: a country database is a few MiB, a city
    /// database about 100 MiB; anything bigger is not what `geoip` expects.
    pub const MAX_DATABASE_BYTES: u64 = 128 * 1024 * 1024;
    /// Records looked at when checking that a database has country data.
    const PROBE_RECORDS: usize = 4096;

    pub struct GeoDb {
        reader: Reader<Vec<u8>>,
    }

    /// The AS number of every network.
    pub struct AsnDb {
        reader: Reader<Vec<u8>>,
    }

    /// Reads all of `from` into `into`, refusing more than `max` bytes:
    /// the size checked before reading can be outgrown by a file that
    /// grows while it is read.
    pub(crate) fn read_at_most(
        from: impl std::io::Read,
        max: u64,
        into: &mut Vec<u8>,
    ) -> Result<(), String> {
        use std::io::Read as _;
        from.take(max + 1)
            .read_to_end(into)
            .map_err(|e| e.to_string())?;
        if into.len() as u64 > max {
            into.clear();
            return Err(format!(
                "it grew past {} MiB while being read",
                max / (1024 * 1024)
            ));
        }
        Ok(())
    }

    /// The file's bytes. Opened without following a link in its last part
    /// (`O_NOFOLLOW`) and without waiting (`O_NONBLOCK`: a FIFO put
    /// in its place cannot hold the apply), and read only when the
    /// descriptor is a regular file. `O_NONBLOCK` is left set: it
    /// changes nothing for reads of a regular file, and nothing else
    /// is read. Storage that does not answer is not waited for longer than
    /// [`crate::waiting::PATIENCE`].
    fn read_database(path: &Path) -> Result<Vec<u8>, String> {
        crate::waiting::within(path, read_database_here)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
    }

    fn read_database_here(path: &Path) -> Result<Vec<u8>, String> {
        let shown = path.display();
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(path).map_err(|e| {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return format!(
                    "cannot open {shown}: it is a symbolic link, which is not followed"
                );
            }
            format!("cannot open {shown}: {e}")
        })?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot read {shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{shown} is not a regular file"));
        }
        if meta.len() > MAX_DATABASE_BYTES {
            return Err(format!(
                "{shown} is larger than {} MiB",
                MAX_DATABASE_BYTES / (1024 * 1024)
            ));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        read_at_most(file, MAX_DATABASE_BYTES, &mut bytes)
            .map_err(|e| format!("cannot read {shown}: {e}"))?;
        Ok(bytes)
    }

    fn verified(bytes: Vec<u8>) -> Result<Reader<Vec<u8>>, String> {
        let reader = Reader::from_source(bytes)
            .map_err(|e| format!("not a readable MaxMind DB (.mmdb) file: {e}"))?;
        reader
            .verify()
            .map_err(|e| format!("the MaxMind DB file is damaged: {e}"))?;
        Ok(reader)
    }

    impl std::fmt::Debug for GeoDb {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GeoDb")
                .field("database_type", &self.reader.metadata().database_type)
                .finish_non_exhaustive()
        }
    }

    impl std::fmt::Debug for AsnDb {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AsnDb")
                .field("database_type", &self.reader.metadata().database_type)
                .finish_non_exhaustive()
        }
    }

    impl AsnDb {
        /// As [`GeoDb::open`].
        pub fn open(path: &Path) -> Result<Self, String> {
            Self::from_bytes(read_database(path)?).map_err(|e| format!("{}: {e}", path.display()))
        }

        /// `bytes` must be a MaxMind DB with AS numbers.
        pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
            let db = Self {
                reader: verified(bytes)?,
            };
            let numbered = db
                .reader
                .networks(maxminddb::WithinOptions::default())
                .map_err(|e| format!("cannot walk the database: {e}"))?
                .take(PROBE_RECORDS)
                .map_while(Result::ok)
                .any(|found| number(&found).is_some());
            if !numbered {
                return Err(format!(
                    "the database ({}) has no AS numbers (autonomous_system_number or asn); use an ASN database",
                    db.reader.metadata().database_type
                ));
            }
            Ok(db)
        }

        /// The AS number of the network `ip` is in; `None` for an address
        /// the database does not list. No allocation.
        pub fn asn(&self, ip: IpAddr) -> Option<u32> {
            let found = self.reader.lookup(ip.to_canonical()).ok()?;
            found.has_data().then(|| number(&found)).flatten()
        }
    }

    /// `autonomous_system_number` (GeoLite2, DB-IP), or `asn` written
    /// `AS64496` (IPinfo).
    fn number(found: &maxminddb::LookupResult<'_, Vec<u8>>) -> Option<u32> {
        found
            .decode_path::<u32>(&[PathElement::Key("autonomous_system_number")])
            .ok()
            .flatten()
            .or_else(|| {
                let s = found
                    .decode_path::<&str>(&[PathElement::Key("asn")])
                    .ok()
                    .flatten()?;
                s.strip_prefix("AS").unwrap_or(s).parse().ok()
            })
            .filter(|n| *n != 0)
    }

    impl GeoDb {
        /// Reads and checks the file ([`read_database`]). Blocking; call
        /// from a blocking task.
        pub fn open(path: &Path) -> Result<Self, String> {
            Self::from_bytes(read_database(path)?).map_err(|e| format!("{}: {e}", path.display()))
        }

        /// `bytes` must be a MaxMind DB with country records.
        pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
            let db = Self {
                reader: verified(bytes)?,
            };
            db.check_country_records()?;
            Ok(db)
        }

        fn check_country_records(&self) -> Result<(), String> {
            let networks = self
                .reader
                .networks(maxminddb::WithinOptions::default())
                .map_err(|e| format!("cannot walk the database: {e}"))?;
            for found in networks.take(PROBE_RECORDS) {
                let Ok(found) = found else { break };
                if found
                    .decode_path::<&str>(COUNTRY_PATHS[0])
                    .ok()
                    .flatten()
                    .or_else(|| found.decode_path::<&str>(COUNTRY_PATHS[1]).ok().flatten())
                    .or_else(|| found.decode_path::<&str>(COUNTRY_PATHS[2]).ok().flatten())
                    .and_then(code)
                    .is_some()
                {
                    return Ok(());
                }
            }
            Err(format!(
                "the database ({}) has no country records (country.iso_code, registered_country.iso_code or country_code); use a country database",
                self.reader.metadata().database_type
            ))
        }

        /// The upper-case ISO code of `ip`; `None` for an address the database
        /// does not list (private, loopback, reserved) or without a country.
        /// No allocation: the code is read as a borrowed string.
        pub fn country(&self, ip: IpAddr) -> Option<[u8; 2]> {
            let found = self.reader.lookup(ip.to_canonical()).ok()?;
            if !found.has_data() {
                return None;
            }
            COUNTRY_PATHS.iter().find_map(|path| {
                found
                    .decode_path::<&str>(path)
                    .ok()
                    .flatten()
                    .and_then(code)
            })
        }
    }

    const COUNTRY_PATHS: [&[PathElement<'static>]; 3] = [
        &[PathElement::Key("country"), PathElement::Key("iso_code")],
        &[
            PathElement::Key("registered_country"),
            PathElement::Key("iso_code"),
        ],
        // IPinfo's country database: `country_code` at the top level.
        &[PathElement::Key("country_code")],
    ];
}

/// Without the `geoip` feature there is no database; `open` says so and
/// the control path refuses documents that use `geoip`.
#[cfg(not(feature = "geoip"))]
#[derive(Debug)]
pub struct GeoDb(());

#[cfg(not(feature = "geoip"))]
impl GeoDb {
    pub fn open(_: &std::path::Path) -> Result<Self, String> {
        Err("this gateway was built without country filtering (cargo feature geoip)".into())
    }

    pub fn country(&self, _: IpAddr) -> Option<[u8; 2]> {
        None
    }
}

#[cfg(not(feature = "geoip"))]
#[derive(Debug)]
pub struct AsnDb(());

#[cfg(not(feature = "geoip"))]
impl AsnDb {
    pub fn open(_: &std::path::Path) -> Result<Self, String> {
        Err("this gateway was built without network filtering (cargo feature geoip)".into())
    }

    pub fn asn(&self, _: IpAddr) -> Option<u32> {
        None
    }
}

/// The databases of the live document.
#[derive(Debug, Clone, Default)]
pub struct Databases {
    pub country: Option<Arc<GeoDb>>,
    /// Read only while a rule names AS numbers.
    pub asn: Option<Arc<AsnDb>>,
}

fn code(s: &str) -> Option<[u8; 2]> {
    match s.as_bytes() {
        [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
            Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()])
        }
        _ => None,
    }
}

/// The compiled `countries` of a route.
#[derive(Debug)]
pub struct CountryFilter {
    allow: Box<[[u8; 2]]>,
    deny: Box<[[u8; 2]]>,
    unknown_allowed: bool,
    db: Arc<GeoDb>,
    route: Box<str>,
    metrics: Arc<Metrics>,
}

impl CountryFilter {
    /// `c` must have passed validation.
    pub fn new(
        c: &ployrix_gateway_config::Countries,
        db: Arc<GeoDb>,
        route: &str,
        metrics: Arc<Metrics>,
    ) -> Result<Self, String> {
        let parse = |list: &[String]| -> Result<Box<[[u8; 2]]>, String> {
            let mut out = list
                .iter()
                .map(|s| {
                    code(s)
                        .filter(|_| s.bytes().all(|b| b.is_ascii_uppercase()))
                        .ok_or_else(|| format!("invalid country code {s:?}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            out.sort_unstable();
            Ok(out.into_boxed_slice())
        };
        Ok(Self {
            allow: parse(&c.allow)?,
            deny: parse(&c.deny)?,
            unknown_allowed: c.unknown_allowed(),
            db,
            route: route.into(),
            metrics,
        })
    }

    /// Whether a client at `ip` may pass (`ip` already canonical). A
    /// refusal is counted.
    pub fn permits(&self, ip: IpAddr) -> bool {
        let country = self.db.country(ip);
        let pass = match country {
            None => self.unknown_allowed,
            Some(c) => {
                self.deny.binary_search(&c).is_err()
                    && (self.allow.is_empty() || self.allow.binary_search(&c).is_ok())
            }
        };
        if !pass {
            self.metrics.country_blocked(&self.route, country);
        }
        pass
    }
}

/// The compiled `asn` of a route.
#[derive(Debug)]
pub struct AsnFilter {
    allow: Box<[u32]>,
    deny: Box<[u32]>,
    unknown_allowed: bool,
    db: Arc<AsnDb>,
    route: Box<str>,
    metrics: Arc<Metrics>,
}

impl AsnFilter {
    /// `c` must have passed validation.
    pub fn new(
        c: &ployrix_gateway_config::AsnRule,
        db: Arc<AsnDb>,
        route: &str,
        metrics: Arc<Metrics>,
    ) -> Self {
        let sorted = |list: &[u32]| {
            let mut out = list.to_vec();
            out.sort_unstable();
            out.into_boxed_slice()
        };
        Self {
            allow: sorted(&c.allow),
            deny: sorted(&c.deny),
            unknown_allowed: c.unknown_allowed(),
            db,
            route: route.into(),
            metrics,
        }
    }

    /// As [`CountryFilter::permits`].
    pub fn permits(&self, ip: IpAddr) -> bool {
        let asn = self.db.asn(ip);
        let denied = asn.filter(|n| self.deny.binary_search(n).is_ok());
        let pass = match asn {
            None => self.unknown_allowed,
            Some(n) => {
                denied.is_none() && (self.allow.is_empty() || self.allow.binary_search(&n).is_ok())
            }
        };
        if !pass {
            // A number of the document is a label; any other is one of
            // tens of thousands.
            self.metrics.asn_blocked(&self.route, asn.is_some(), denied);
        }
        pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_two_ascii_letters() {
        assert_eq!(code("it"), Some(*b"IT"));
        assert_eq!(code("TR"), Some(*b"TR"));
        for bad in ["", "I", "ITA", "I1", "\u{130}T", "  "] {
            assert_eq!(code(bad), None, "{bad:?}");
        }
    }

    /// A read stops at the limit and refuses what goes past it, even when
    /// the size checked before was smaller.
    #[cfg(feature = "geoip")]
    #[test]
    fn a_read_past_the_limit_is_refused() {
        let max = 2 * 1024 * 1024;
        let mut out = Vec::new();
        let at = vec![7u8; max as usize];
        real::read_at_most(at.as_slice(), max, &mut out).expect("exactly the limit is read");
        assert_eq!(out.len() as u64, max);
        let mut out = Vec::new();
        let over = vec![7u8; max as usize + 1];
        let err = real::read_at_most(over.as_slice(), max, &mut out).expect_err("one byte over");
        assert!(err.contains("grew past 2 MiB"), "{err}");
        assert!(out.is_empty());
    }

    /// A link is not followed and a FIFO is refused at once, without
    /// waiting for a writer.
    #[cfg(all(feature = "geoip", unix))]
    #[test]
    fn a_link_or_a_fifo_is_not_read() {
        let d = std::env::temp_dir().join(format!("pgw-geoip-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let target = d.join("real.mmdb");
        std::fs::write(&target, b"not a database at all").expect("file");
        let link = d.join("link.mmdb");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let err = GeoDb::open(&link).unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");

        let fifo = d.join("fifo.mmdb");
        let ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo")
            .success();
        assert!(ok, "mkfifo");
        let (tx, rx) = std::sync::mpsc::channel();
        let at = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(GeoDb::open(&at).map(drop));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10));
        if got.is_err() {
            // Let the waiting open go before failing.
            let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
        }
        let err = got.expect("not held by the FIFO").unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(feature = "geoip")]
    #[test]
    fn garbage_is_not_a_database() {
        let err = GeoDb::from_bytes(b"not a database at all".to_vec()).unwrap_err();
        assert!(err.contains("not a readable MaxMind DB"), "{err}");
    }
}
