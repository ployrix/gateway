//! Signed gateway releases: the manifest (`manifest.json`, signed with
//! Ed25519 in `manifest.json.sig`, base64), versions, and the files an
//! installation of this machine's architecture needs.
//!
//! The panel uses this to check for and download an update; the installer
//! (as root) uses it again on its own copy of the files before installing.
//! Files are fetched from the configured release URL by their fixed names,
//! never from URLs inside the manifest. The source may answer with
//! redirects (GitHub Releases sends every download to its asset host);
//! they are followed under the rules of [`outbound::get_following`]. Where
//! the bytes came from decides nothing: the manifest counts only with this
//! installation's release key's signature ([`Source::check`]), a program
//! only with the hash that manifest gives it, checked before the file is
//! written to the staging directory ([`Source::download`]); root checks
//! the staged copy once more ([`verify_dir`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use rustls::ClientConfig;
use serde::Deserialize;

use crate::outbound::{self, Endpoint};

pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.json.sig";
pub const PRODUCT: &str = "ployrix-gateway";
/// The programs of a panel installation, in install order.
pub const PARTS: [&str; 3] = ["gateway", "gateway-admin", "gateway-installer"];

const MAX_MANIFEST: usize = 256 * 1024;
const MAX_SIGNATURE: usize = 1024;
/// A release binary (the gateway is about 7 MiB).
pub const MAX_BINARY: usize = 64 << 20;
const SMALL_DEADLINE: Duration = Duration::from_secs(20);
const FILE_DEADLINE: Duration = Duration::from_secs(300);

/// `MAJOR.MINOR.PATCH[-pre]`, ordered as semver orders them (a
/// pre-release is older than its release; see [`pre_release_order`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Option<String>,
}

impl Version {
    pub fn parse(v: &str) -> Result<Self, String> {
        let bad = || format!("version {v:?} is not MAJOR.MINOR.PATCH[-pre]");
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(bad());
        }
        let mut n = [0u64; 3];
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            n[i] = p.parse().map_err(|_| bad())?;
        }
        if let Some(p) = pre
            && (p.is_empty()
                || p.len() > 32
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                // SemVer: no empty part and no number with a leading zero
                // (two spellings of one version would not be equal).
                || p.split('.').any(|part| {
                    part.is_empty()
                        || part.len() > 1
                            && part.starts_with('0')
                            && part.bytes().all(|c| c.is_ascii_digit())
                }))
        {
            return Err(bad());
        }
        Ok(Self {
            core: n,
            pre: pre.map(str::to_owned),
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        self.core
            .cmp(&other.core)
            .then(match (&self.pre, &other.pre) {
                (None, None) => Equal,
                (None, Some(_)) => Greater,
                (Some(_), None) => Less,
                (Some(a), Some(b)) => pre_release_order(a, b),
            })
    }
}

/// The order of two pre-release tags as SemVer 2.0.0 §11 gives it: by
/// their dot-separated parts; numbers by value and before words, words by
/// ASCII; with all shared parts equal, the tag with fewer parts is first
/// (`beta.2` < `beta.10`, `beta` < `beta.1`, `beta.9` < `rc.1`).
fn pre_release_order(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    // A number of any length: without its leading zeros, the longer is larger.
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then(|| {
            let digits = s.trim_start_matches('0');
            (digits.len(), digits.to_owned())
        })
    };
    let (mut left, mut right) = (a.split('.'), b.split('.'));
    loop {
        let order = match (left.next(), right.next()) {
            (None, None) => return Equal,
            (None, Some(_)) => return Less,
            (Some(_), None) => return Greater,
            (Some(x), Some(y)) => match (number(x), number(y)) {
                (Some(m), Some(n)) => m.cmp(&n),
                (Some(_), None) => Less,
                (None, Some(_)) => Greater,
                (None, None) => x.cmp(y),
            },
        };
        if order != Equal {
            return order;
        }
    }
}

/// A raw Ed25519 public key from base64.
pub fn parse_public(b64: &str) -> Result<[u8; 32], String> {
    let key: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "the release public key must be 32 bytes of base64 (Ed25519)".to_owned())?;
    if small_order(&key) {
        return Err(
            "the release public key is not a usable Ed25519 key (a point of small order: \
             anyone could sign for it)"
                .into(),
        );
    }
    Ok(key)
}

/// Whether `key` is one of the few points of order 1, 2, 4 or 8 (all
/// zeros among them). No key pair has such a public key, and for one a
/// fixed signature (the neutral point and zero) verifies whenever the
/// message's hash is a multiple of the order: every message for the
/// neutral point, one in eight at worst. Asked with 256 messages, such a
/// key is missed with a chance of (7/8)^256; a real key never passes one.
fn small_order(key: &[u8; 32]) -> bool {
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key);
    (0..=u8::MAX).any(|i| key.verify(&[i], &forged).is_ok())
}

/// Checks the manifest's signature with `public`.
pub fn verify_signature(manifest: &[u8], sig_b64: &[u8], public: &[u8; 32]) -> Result<(), String> {
    let text = std::str::from_utf8(sig_b64).map_err(|_| "the signature is not text")?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|_| "the signature is not base64")?;
    if small_order(public) {
        return Err("the release public key is not a usable Ed25519 key".into());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(manifest, &sig)
        .map_err(|_| "the release manifest is not signed by this installation's release key".into())
}

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
}

/// A signed gateway manifest (unknown fields are allowed: it is signed,
/// and newer releases may add some).
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    #[serde(default)]
    pub released: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    pub assets: BTreeMap<String, Asset>,
}

/// One file this machine needs from a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needed {
    /// The release file name (`ployrix-gateway-linux-x86_64`).
    pub file: String,
    pub sha256: String,
}

/// This machine's release architecture.
pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

impl Manifest {
    /// Parses a manifest whose signature was checked.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let m: Manifest = serde_json::from_slice(bytes).map_err(|e| format!("{MANIFEST}: {e}"))?;
        if m.product != PRODUCT {
            return Err(format!("{MANIFEST} is for {:?}, not {PRODUCT}", m.product));
        }
        Version::parse(&m.version)?;
        Ok(m)
    }

    pub fn version(&self) -> Version {
        Version::parse(&self.version).unwrap_or(Version {
            core: [0; 3],
            pre: Some("invalid".into()),
        })
    }

    /// The programs of [`PARTS`] for `arch`, each with its hash; all three
    /// must be there, named as the release names them.
    pub fn needed(&self, arch: &str) -> Result<Vec<Needed>, String> {
        let mut out = Vec::new();
        for part in PARTS {
            let key = format!("{part}-linux-{arch}");
            let file = format!("ployrix-{part}-linux-{arch}");
            let a = self
                .assets
                .get(&key)
                .ok_or_else(|| format!("release {} has no {file}", self.version))?;
            if a.url.rsplit('/').next() != Some(file.as_str()) {
                return Err(format!("{key}: {} does not name {file}", a.url));
            }
            let sha = a.sha256.to_ascii_lowercase();
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{key}: not a SHA-256"));
            }
            out.push(Needed { file, sha256: sha });
        }
        Ok(out)
    }
}

/// A release that was fetched and whose signature holds.
#[derive(Debug, Clone)]
pub struct Checked {
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Where releases come from and who signs them.
#[derive(Clone)]
pub struct Source {
    endpoint: Endpoint,
    public: [u8; 32],
    tls: Arc<ClientConfig>,
    redirects: outbound::Redirects,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.endpoint)
    }
}

impl Source {
    pub fn new(url: &str, public_key: &str) -> Result<Self, String> {
        Ok(Self {
            endpoint: outbound::parse(url.trim(), "update URL")?,
            public: parse_public(public_key)?,
            tls: Arc::new(outbound::client_config()),
            redirects: outbound::Redirects::default(),
        })
    }

    pub fn url(&self) -> String {
        self.endpoint.to_string()
    }

    /// One release file by its fixed name: at most `max` bytes within
    /// `deadline`, redirects included. No credentials are sent.
    async fn fetch(&self, name: &str, max: usize, deadline: Duration) -> Result<Vec<u8>, String> {
        outbound::get_following(
            &self.endpoint,
            &self.tls,
            name,
            &[],
            max,
            deadline,
            &self.redirects,
        )
        .await
        .map(|b| b.to_vec())
    }

    /// Fetches the manifest and its signature and checks them.
    pub async fn check(&self) -> Result<Checked, String> {
        let manifest_bytes = self.fetch(MANIFEST, MAX_MANIFEST, SMALL_DEADLINE).await?;
        let signature = self.fetch(SIGNATURE, MAX_SIGNATURE, SMALL_DEADLINE).await?;
        verify_signature(&manifest_bytes, &signature, &self.public)?;
        let manifest = Manifest::parse(&manifest_bytes)?;
        Ok(Checked {
            manifest,
            manifest_bytes,
            signature,
        })
    }

    /// Downloads this machine's files of a checked release into `dir`
    /// (which must exist and be empty), checking each hash; the manifest
    /// and signature are written too, so the directory can be checked
    /// again on its own ([`verify_dir`]).
    pub async fn download(&self, release: &Checked, dir: &Path) -> Result<(), String> {
        let needed = release.manifest.needed(arch())?;
        for n in &needed {
            let bytes = self.fetch(&n.file, MAX_BINARY, FILE_DEADLINE).await?;
            let got = ployrix_security::sha256_hex(&bytes);
            if got != n.sha256 {
                return Err(format!(
                    "{}: SHA-256 is {got}, the signed manifest says {}",
                    n.file, n.sha256
                ));
            }
            write_new(&dir.join(&n.file), &bytes)?;
        }
        write_new(&dir.join(MANIFEST), &release.manifest_bytes)?;
        write_new(&dir.join(SIGNATURE), &release.signature)?;
        Ok(())
    }
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o640).custom_flags(libc_nofollow());
    }
    o.open(path)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.sync_all()
        })
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(unix)]
fn libc_nofollow() -> i32 {
    // From libc: the value differs by architecture (Linux arm64 vs x86).
    libc::O_NOFOLLOW
}

/// Reads a release file by name, at most so many bytes.
pub type ReadFile<'a> = dyn Fn(&str, usize) -> Result<Vec<u8>, String> + 'a;

/// Checks a directory holding a release for this machine: the signature
/// with `public`, the product, `version` exactly, a version newer than
/// `installed`, and every needed file's hash. Returns the manifest.
///
/// Files are read with [`read_file`], so the caller decides how (root
/// reads its own copy).
pub fn verify_dir(
    read_file: &ReadFile<'_>,
    public: &[u8; 32],
    version: &str,
    installed: &str,
) -> Result<Manifest, String> {
    let bytes = read_file(MANIFEST, MAX_MANIFEST)?;
    let sig = read_file(SIGNATURE, MAX_SIGNATURE)?;
    verify_signature(&bytes, &sig, public)?;
    let m = Manifest::parse(&bytes)?;
    if m.version != version {
        return Err(format!(
            "the staged release is {}, the request names {version}",
            m.version
        ));
    }
    let installed_v = Version::parse(installed)?;
    if m.version() <= installed_v {
        return Err(format!(
            "release {} is not newer than the installed {installed}; downgrades are refused",
            m.version
        ));
    }
    for n in m.needed(arch())? {
        let data = read_file(&n.file, MAX_BINARY)?;
        let got = ployrix_security::sha256_hex(&data);
        if got != n.sha256 {
            return Err(format!(
                "{}: SHA-256 is {got}, the signed manifest says {}",
                n.file, n.sha256
            ));
        }
    }
    Ok(m)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    pub fn key() -> (Ed25519KeyPair, String) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        (kp, public)
    }

    /// A release folder's files for this machine: name -> bytes.
    pub fn release(kp: &Ed25519KeyPair, version: &str) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut assets = serde_json::Map::new();
        for part in PARTS {
            let file = format!("ployrix-{part}-linux-{}", arch());
            let data = format!("\x7fELF {part} {version}").into_bytes();
            assets.insert(
                format!("{part}-linux-{}", arch()),
                serde_json::json!({
                    "url": format!("https://releases.example.test/{file}"),
                    "sha256": ployrix_security::sha256_hex(&data),
                }),
            );
            files.insert(file, data);
        }
        let m = serde_json::to_vec_pretty(&serde_json::json!({
            "product": PRODUCT, "version": version, "released": "2026-12-12T00:00:00Z",
            "notes": "test release", "assets": assets,
        }))
        .unwrap();
        let sig = base64::engine::general_purpose::STANDARD.encode(kp.sign(&m).as_ref());
        files.insert(MANIFEST.into(), m);
        files.insert(SIGNATURE.into(), sig.into_bytes());
        files
    }

    fn reader(
        files: &BTreeMap<String, Vec<u8>>,
    ) -> impl Fn(&str, usize) -> Result<Vec<u8>, String> + '_ {
        |n, max| {
            let d = files.get(n).cloned().ok_or(format!("{n}: missing"))?;
            if d.len() > max {
                return Err(format!("{n}: too large"));
            }
            Ok(d)
        }
    }

    #[test]
    fn versions_order_like_semver() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("0.2.0") > v("0.1.9"));
        assert!(v("1.0.0") > v("1.0.0-rc.1"));
        assert!(v("0.10.0") > v("0.9.0"));
        // Pre-releases: numbers by value, not as text.
        assert!(v("0.1.0-beta.10") > v("0.1.0-beta.9"));
        assert!(v("0.1.0-beta.2") > v("0.1.0-beta.1"));
        assert!(v("0.1.0-rc.1") > v("0.1.0-beta.12"));
        assert!(v("0.1.0-beta.1") > v("0.1.0-beta"));
        assert!(v("0.1.0-beta.1") > v("0.1.0-alpha.7"));
        assert!(v("0.1.0-beta.x") > v("0.1.0-beta.99"));
        assert!(v("0.1.0") > v("0.1.0-rc.3"));
        // The first beta is offered the final release of its version.
        assert!(v("0.1.0") > v("0.1.0-beta.1"));
        assert!(v("0.1.1-beta.1") > v("0.1.0"));
        assert_eq!(
            pre_release_order("beta.123456789012345678901234", "beta.9"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(v("1.2.3"), v("1.2.3"));
        for bad in [
            "1.2",
            "1.2.3.4",
            "a.b.c",
            "1.2.3-",
            "01.2.3x",
            "1.2.3-a b",
            "1.2.3-beta.01",
            "1.2.3-beta..1",
            "1.2.3-.1",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_signed_newer_release_verifies() {
        let (kp, public) = key();
        let files = release(&kp, "0.2.0");
        let pk = parse_public(&public).unwrap();
        let m = verify_dir(&reader(&files), &pk, "0.2.0", "0.1.0").unwrap();
        assert_eq!(m.notes.as_deref(), Some("test release"));
    }

    #[test]
    fn wrong_key_tampering_and_downgrades_are_refused() {
        let (kp, public) = key();
        let (_, other) = key();
        let pk = parse_public(&public).unwrap();
        let files = release(&kp, "0.2.0");
        let other_pk = parse_public(&other).unwrap();
        assert!(
            verify_dir(&reader(&files), &other_pk, "0.2.0", "0.1.0")
                .unwrap_err()
                .contains("not signed")
        );
        // A changed binary.
        let mut t = files.clone();
        let f = format!("ployrix-gateway-linux-{}", arch());
        t.get_mut(&f).unwrap().push(b'!');
        assert!(
            verify_dir(&reader(&t), &pk, "0.2.0", "0.1.0")
                .unwrap_err()
                .contains("SHA-256")
        );
        // A changed manifest (signature no longer holds).
        let mut t = files.clone();
        t.get_mut(MANIFEST).unwrap().push(b' ');
        assert!(verify_dir(&reader(&t), &pk, "0.2.0", "0.1.0").is_err());
        // Same or older than installed; and a version other than asked.
        assert!(
            verify_dir(&reader(&files), &pk, "0.2.0", "0.2.0")
                .unwrap_err()
                .contains("downgrades")
        );
        assert!(verify_dir(&reader(&files), &pk, "0.2.0", "0.3.0").is_err());
        assert!(verify_dir(&reader(&files), &pk, "0.2.1", "0.1.0").is_err());
        // A missing program.
        let mut t = files.clone();
        t.remove(&format!("ployrix-gateway-installer-linux-{}", arch()));
        assert!(verify_dir(&reader(&t), &pk, "0.2.0", "0.1.0").is_err());
    }

    #[test]
    fn manifests_of_other_products_are_refused() {
        let m = br#"{"product":"ployrix","version":"1.0.0","assets":{}}"#;
        assert!(Manifest::parse(m).is_err());
    }

    /// A source whose files are served through redirects by servers of
    /// [`outbound::tests::Net`].
    fn redirected_source(
        net: &outbound::tests::Net,
        first: &outbound::tests::Site,
        public: &str,
    ) -> Source {
        Source {
            endpoint: outbound::parse(&format!("https://a.test:{}/latest/", first.port), "x")
                .unwrap(),
            public: parse_public(public).unwrap(),
            tls: net.client.clone(),
            redirects: net.redirects(),
        }
    }

    /// Two servers as a release host and its asset host: every file of
    /// `files` is redirected from `/latest/<name>` on the first to
    /// `/tag/<name>` there, and from that to the second.
    async fn redirecting_hosts(
        net: &outbound::tests::Net,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> outbound::tests::Site {
        use outbound::tests::Reply;
        let assets = net
            .site(
                files
                    .iter()
                    .map(|(n, d)| (format!("/assets/{n}?sig=s%3D"), Reply::File(d.clone())))
                    .collect(),
            )
            .await;
        let mut front = BTreeMap::new();
        for n in files.keys() {
            front.insert(format!("/latest/{n}"), Reply::To(format!("/tag/{n}")));
            front.insert(
                format!("/tag/{n}"),
                Reply::To(format!(
                    "https://b.test:{}/assets/{n}?sig=s%3D",
                    assets.port
                )),
            );
        }
        net.site(front).await
    }

    #[tokio::test]
    async fn a_release_behind_redirects_is_checked_and_staged() {
        let (kp, public) = key();
        let files = release(&kp, "0.2.0");
        let net = outbound::tests::Net::new();
        let front = redirecting_hosts(&net, &files).await;
        let src = redirected_source(&net, &front, &public);
        let checked = src.check().await.expect("the signed manifest");
        assert_eq!(checked.manifest.version, "0.2.0");
        let dir = std::env::temp_dir().join(format!(
            "pgw-redirected-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().unwrap()[..8]
        ));
        std::fs::create_dir(&dir).unwrap();
        src.download(&checked, &dir).await.expect("download");
        let read = |n: &str, _: usize| std::fs::read(dir.join(n)).map_err(|e| e.to_string());
        verify_dir(&read, &parse_public(&public).unwrap(), "0.2.0", "0.1.0")
            .expect("the staged release verifies");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn what_a_redirect_leads_to_is_held_to_the_signed_manifest() {
        let (kp, public) = key();
        let net = outbound::tests::Net::new();

        // A program other than the one the manifest names: nothing of it
        // is written.
        let mut files = release(&kp, "0.2.0");
        let program = format!("ployrix-gateway-linux-{}", arch());
        files.insert(program.clone(), b"\x7fELF something else".to_vec());
        let front = redirecting_hosts(&net, &files).await;
        let src = redirected_source(&net, &front, &public);
        let checked = src.check().await.expect("the manifest itself is signed");
        let dir = std::env::temp_dir().join(format!(
            "pgw-redirected-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().unwrap()[..8]
        ));
        std::fs::create_dir(&dir).unwrap();
        let err = src.download(&checked, &dir).await.expect_err("tampered");
        assert!(err.contains("SHA-256"), "{err}");
        assert!(!dir.join(&program).exists());
        let _ = std::fs::remove_dir_all(&dir);

        // A release signed by another key.
        let (other, _) = key();
        let front = redirecting_hosts(&net, &release(&other, "0.3.0")).await;
        let err = redirected_source(&net, &front, &public)
            .check()
            .await
            .expect_err("another key");
        assert!(err.contains("not signed"), "{err}");
    }
}
