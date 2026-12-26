//! Certificates chosen by SNI, swappable without restarting listeners.
//!
//! Every HTTPS listener shares one [`SniResolver`] that reads the live
//! [`CertStore`] for each handshake. Applying a new configuration swaps the
//! store: new handshakes get the new certificate while established
//! connections keep the session they negotiated (graceful rotation).

use crate::snapshot::Snapshot;
use arc_swap::ArcSwap;
use ployrix_gateway_config::Certificate;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("certificate '{name}': cannot read {path}: {source}")]
    Read {
        name: String,
        path: String,
        source: std::io::Error,
    },
    #[error("certificate '{name}': {message}")]
    Invalid { name: String, message: String },
}

impl CertError {
    /// Whether the storage the file is on did not answer.
    pub(crate) fn is_silence(&self) -> bool {
        matches!(self, Self::Read { source, .. } if source.kind() == std::io::ErrorKind::TimedOut)
    }
}

/// A loaded store, each certificate's key, and the stamps of its files.
pub type Loaded = (
    CertStore,
    Vec<Arc<CertifiedKey>>,
    Vec<crate::cert_watch::PairStamp>,
);

#[derive(Debug, Default, Clone)]
pub struct CertStore {
    exact: HashMap<Box<str>, Arc<CertifiedKey>>,
    wildcard: HashMap<Box<str>, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
}

impl CertStore {
    /// Loads and checks every certificate. Any failure rejects the whole
    /// set, so a broken file never replaces a working certificate.
    pub fn load(certs: &[Certificate], provider: &CryptoProvider) -> Result<Self, CertError> {
        Ok(Self::load_keys(certs, provider)?.0)
    }

    /// [`Self::load`], also returning each certificate's key in the order
    /// of `certs` (the file watch replaces them one by one).
    pub fn load_keys(
        certs: &[Certificate],
        provider: &CryptoProvider,
    ) -> Result<(Self, Vec<Arc<CertifiedKey>>), CertError> {
        let (store, keys, _) = Self::load_stamped(certs, provider)?;
        Ok((store, keys))
    }

    /// [`Self::load_keys`], also returning the stamps of the files read.
    pub fn load_stamped(
        certs: &[Certificate],
        provider: &CryptoProvider,
    ) -> Result<Loaded, CertError> {
        let mut keys = Vec::with_capacity(certs.len());
        let mut stamps = Vec::with_capacity(certs.len());
        for c in certs {
            let (key, stamp) = load_stamped(c, provider);
            keys.push(Arc::new(key?));
            stamps.push(stamp);
        }
        Ok((Self::from_keys(certs, &keys), keys, stamps))
    }

    /// The store for `certs` with `keys[i]` serving `certs[i]`.
    pub fn from_keys(certs: &[Certificate], keys: &[Arc<CertifiedKey>]) -> Self {
        let mut store = Self::default();
        for (c, key) in certs.iter().zip(keys) {
            for host in &c.hosts {
                match host.strip_prefix("*.") {
                    Some(parent) => store.wildcard.insert(parent.into(), key.clone()),
                    None => store.exact.insert(host.as_str().into(), key.clone()),
                };
            }
            if c.default {
                store.default = Some(key.clone());
            }
        }
        store
    }

    /// Adds certificates for hosts this store does not serve yet. A file
    /// that does not load is skipped and reported, never fatal: these are
    /// certificates the gateway manages itself and will issue again.
    pub fn add_missing(&mut self, certs: &[Certificate], provider: &CryptoProvider) -> Vec<String> {
        let mut problems = Vec::new();
        let mut silent = false;
        for c in certs {
            // (They are in one folder: the others would be waited for in
            // vain, too.)
            if silent {
                problems.push(format!("certificate '{}': not read either", c.name));
                continue;
            }
            match load_one(c, provider) {
                Ok(ck) => {
                    let key = Arc::new(ck);
                    for host in &c.hosts {
                        let slot = match host.strip_prefix("*.") {
                            Some(parent) => self.wildcard.entry(parent.into()),
                            None => self.exact.entry(host.as_str().into()),
                        };
                        slot.or_insert_with(|| key.clone());
                    }
                }
                Err(e) => {
                    silent = e.is_silence();
                    problems.push(e.to_string());
                }
            }
        }
        problems
    }

    /// Certificate for a normalized host name (exact, then wildcard). The
    /// default certificate is not considered.
    pub fn for_host(&self, host: &str) -> Option<&Arc<CertifiedKey>> {
        self.exact.get(host).or_else(|| {
            host.split_once('.')
                .and_then(|(_, parent)| self.wildcard.get(parent))
        })
    }

    /// Certificate for a handshake: by SNI, else the default.
    pub fn for_sni(&self, sni: Option<&str>) -> Option<&Arc<CertifiedKey>> {
        sni.and_then(|s| self.for_host(s)).or(self.default.as_ref())
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0 && self.default.is_none()
    }
}

/// Whether `c` would load (files readable, PEM valid, key matching).
pub fn check(c: &Certificate, provider: &CryptoProvider) -> Result<(), CertError> {
    load_one(c, provider).map(|_| ())
}

pub(crate) fn load_one(
    c: &Certificate,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, CertError> {
    load_stamped(c, provider).0
}

/// Largest certificate chain or key file read: a long chain is a few tens
/// of KiB, so anything near this is not a certificate (and `/dev/zero` or
/// a huge file never reaches memory).
pub const MAX_PEM_FILE: u64 = 1024 * 1024;

/// Loads `c` and returns the stamps of the files as they were read, taken
/// from the same open files (a file replaced between the look and the read
/// is seen by the next look).
pub(crate) fn load_stamped(
    c: &Certificate,
    provider: &CryptoProvider,
) -> (
    Result<CertifiedKey, CertError>,
    crate::cert_watch::PairStamp,
) {
    let read = |path: &std::path::Path, key: bool| {
        read_pem_file(path, key).map_err(|source| CertError::Read {
            name: c.name.clone(),
            path: path.display().to_string(),
            source,
        })
    };
    let cert = read(&c.cert_path, false);
    // (Where the first does not answer, the second is not waited for, too.)
    let cert = match cert {
        Err(e) if e.is_silence() => return (Err(e), (None, None)),
        cert => cert,
    };
    let key = read(&c.key_path, true);
    let stamps = (
        cert.as_ref().ok().map(|r| r.1),
        key.as_ref().ok().map(|r| r.1),
    );
    let loaded = match (cert, key) {
        (Ok((cert, _)), Ok((key, _))) => load_pem(&c.name, &c.hosts, &cert, &key, provider),
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    (loaded, stamps)
}

/// Reads a certificate or key file: opened without blocking (a FIFO swapped
/// in would otherwise hold the reading thread, and an apply with it),
/// required to be a regular file of at most [`MAX_PEM_FILE`] bytes, and
/// stamped from the open file. A key file group or others can read is
/// loaded with a warning, whoever owns it: the installer's 0640 layout for
/// credential files does not apply to private keys. The bytes are wiped
/// when dropped (a key's are a secret).
pub(crate) fn read_pem_file(
    path: &std::path::Path,
    key: bool,
) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, crate::cert_watch::FileStamp)> {
    let (bytes, meta) = read_regular(path, MAX_PEM_FILE)?;
    if key {
        warn_if_shared(path, &meta, "private key file", SharedGroup::Refused);
    }
    Ok((bytes, crate::cert_watch::FileStamp::from_metadata(&meta)))
}

/// Largest file read as a credential (an API token, a password, a few
/// header lines): anything larger is not one.
pub const MAX_CREDENTIAL_FILE: u64 = 64 * 1024;

/// Reads a file that holds a credential (a DNS provider or catalog token,
/// a hook password, exporter headers, the admin token) as text, with the
/// rules of a key file: opened without blocking, a regular file only, at
/// most [`MAX_CREDENTIAL_FILE`] bytes however it grows meanwhile, a
/// warning when group or others can read it (except the installer's
/// 0640 root:<the gateway's group> layout). The text is wiped when
/// dropped. Blocking: call it off the async workers.
pub fn read_credential_file(path: &std::path::Path) -> std::io::Result<zeroize::Zeroizing<String>> {
    let (mut bytes, meta) = read_regular(path, MAX_CREDENTIAL_FILE)?;
    warn_if_shared(path, &meta, "credential file", SharedGroup::InstallerLayout);
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(zeroize::Zeroizing::new(text)),
        Err(e) => {
            // The bytes come back inside the error: wiped, never shown.
            drop(zeroize::Zeroizing::new(e.into_bytes()));
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not UTF-8 text",
            ))
        }
    }
}

/// [`read_credential_file`] from async code: on the blocking pool.
pub async fn read_credential_file_async(
    path: &std::path::Path,
) -> std::io::Result<zeroize::Zeroizing<String>> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_credential_file(&path))
        .await
        .map_err(std::io::Error::other)?
}

/// The bytes of a regular file of at most `max` bytes, and the metadata
/// of the file as opened (so what was checked is what was read). Storage
/// that does not answer is not waited for longer than
/// [`crate::waiting::PATIENCE`].
fn read_regular(
    path: &std::path::Path,
    max: u64,
) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, std::fs::Metadata)> {
    crate::waiting::within(path, move |path| read_regular_here(path, max))?
}

fn read_regular_here(
    path: &std::path::Path,
    max: u64,
) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, std::fs::Metadata)> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let too_large = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        )
    };
    if meta.len() > max {
        return Err(too_large());
    }
    // Room for the most that is ever read, whatever the size said: the
    // buffer never moves while it is filled, also when the file grows
    // after the look, so no copy of a secret is left behind in freed
    // memory.
    let room = usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX);
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(room));
    // The size can change after the look: the read is bounded too.
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(too_large());
    }
    Ok((bytes, meta))
}

/// Whether a secret file may be readable by the gateway's own group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SharedGroup {
    /// Credential files: the installer's 0640 root:<the gateway's group>
    /// layout is accepted (see [`shared_beyond_own_group`]).
    InstallerLayout,
    /// Private TLS keys: any group or other access is shared.
    Refused,
}

/// Warns when group or others may read a file that holds a secret.
fn warn_if_shared(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
    what: &str,
    group: SharedGroup,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode();
        if shared_beyond_own_group(mode, meta.uid(), meta.gid(), own_gid(), group) {
            tracing::warn!(
                path = %path.display(),
                mode = format_args!("{:o}", mode & 0o777),
                "{what} is readable by group or others; make it 0600"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta, what, group);
}

/// Whether a secret file is open to more than the gateway itself.
///
/// For credential files ([`SharedGroup::InstallerLayout`]) the installer's
/// layout is accepted: a file owned by root, readable by the gateway's own
/// group and no one else (0640 root:<service group>). Root keeps ownership
/// so the service cannot change the file. The group holds the gateway's
/// service account and, on purpose, the panel's service account
/// `ployrix-gw-admin`, which reads the admin token through it. Private TLS
/// keys ([`SharedGroup::Refused`]) get no such exception: the panel has no
/// reason to read them. Anything else that grants group or others access
/// is shared.
fn shared_beyond_own_group(
    mode: u32,
    uid: u32,
    gid: u32,
    own_gid: Option<u32>,
    group: SharedGroup,
) -> bool {
    if mode & 0o077 == 0 {
        return false;
    }
    let installer_layout = group == SharedGroup::InstallerLayout
        && uid == 0
        && mode & 0o037 == 0
        && own_gid == Some(gid);
    !installer_layout
}

/// The effective group id of this process (Linux: `/proc/self/status`).
fn own_gid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Gid:"))?;
    // Real, effective, saved, filesystem.
    line.split_whitespace().nth(2)?.parse().ok()
}

#[cfg(test)]
mod shared_file_tests {
    use super::SharedGroup::{InstallerLayout, Refused};
    use super::shared_beyond_own_group;

    #[test]
    fn a_private_file_is_not_shared() {
        for group in [InstallerLayout, Refused] {
            assert!(!shared_beyond_own_group(
                0o100600,
                999,
                999,
                Some(999),
                group
            ));
        }
    }

    #[test]
    fn the_installer_layout_is_not_shared_for_a_credential_file() {
        // 0640 root:<the gateway's own group>.
        assert!(!shared_beyond_own_group(
            0o100640,
            0,
            998,
            Some(998),
            InstallerLayout
        ));
    }

    #[test]
    fn a_private_key_in_the_installer_layout_is_shared() {
        // The panel's account is in the gateway's group: a key readable
        // by that group is readable by the panel.
        assert!(shared_beyond_own_group(
            0o100640,
            0,
            998,
            Some(998),
            Refused
        ));
    }

    #[test]
    fn a_group_readable_file_of_another_group_is_shared() {
        for group in [InstallerLayout, Refused] {
            assert!(shared_beyond_own_group(0o100640, 0, 100, Some(998), group));
            assert!(shared_beyond_own_group(0o100640, 0, 998, None, group));
        }
    }

    #[test]
    fn group_write_others_or_a_non_root_owner_are_shared() {
        for group in [InstallerLayout, Refused] {
            assert!(shared_beyond_own_group(0o100660, 0, 998, Some(998), group));
            assert!(shared_beyond_own_group(0o100644, 0, 998, Some(998), group));
            assert!(shared_beyond_own_group(
                0o100640,
                1000,
                998,
                Some(998),
                group
            ));
        }
    }
}

/// Loads a PEM chain and key held in memory: the key must match the
/// certificate, and the certificate must be valid for every host.
pub fn load_pem(
    name: &str,
    hosts: &[String],
    cert_pem: &[u8],
    key_pem: &[u8],
    provider: &CryptoProvider,
) -> Result<CertifiedKey, CertError> {
    let invalid = |message: String| CertError::Invalid {
        name: name.to_owned(),
        message,
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| invalid(format!("bad PEM in cert_path: {e}")))?;
    if chain.is_empty() {
        return Err(invalid("cert_path holds no certificate".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| invalid(format!("bad PEM in key_path: {e}")))?;
    let ck = CertifiedKey::from_der(chain, key, provider).map_err(|e| {
        invalid(format!(
            "key does not match the certificate or is unsupported: {e}"
        ))
    })?;
    let ee = webpki::EndEntityCert::try_from(&ck.cert[0])
        .map_err(|e| invalid(format!("cannot parse the certificate: {e:?}")))?;
    for host in hosts {
        valid_for(&ee, host).map_err(invalid)?;
    }
    Ok(ck)
}

fn valid_for(ee: &webpki::EndEntityCert<'_>, host: &str) -> Result<(), String> {
    // A wildcard entry must be backed by a wildcard certificate: test it
    // with a label no exact certificate would name.
    let probe = match host.strip_prefix("*.") {
        Some(parent) => format!("ployrix-wildcard-probe.{parent}"),
        None => host.to_owned(),
    };
    let name = ServerName::try_from(probe.trim_start_matches('[').trim_end_matches(']'))
        .map_err(|_| format!("host '{host}' is not a valid server name"))?;
    ee.verify_is_valid_for_subject_name(&name)
        .map_err(|_| format!("certificate is not valid for host '{host}'"))
}

/// Those of `hosts` that [`load_pem`] would refuse this certificate for.
#[cfg(feature = "kubernetes")]
pub(crate) fn not_valid_for(cert_pem: &[u8], hosts: &[String]) -> Vec<String> {
    let chain = CertificateDer::pem_slice_iter(cert_pem).next();
    let Some(Ok(leaf)) = chain else {
        return hosts.to_vec();
    };
    let Ok(ee) = webpki::EndEntityCert::try_from(&leaf) else {
        return hosts.to_vec();
    };
    hosts
        .iter()
        .filter(|h| valid_for(&ee, h).is_err())
        .cloned()
        .collect()
}

/// Picks the certificate from the live snapshot at handshake time, so
/// routes and certificates always change together.
#[derive(Debug)]
pub struct SniResolver(pub Arc<ArcSwap<Snapshot>>);

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = match hello.server_name() {
            Some(s) if !s.bytes().any(|b| b.is_ascii_uppercase()) => Some(Cow::Borrowed(s)),
            Some(s) => Some(Cow::Owned(s.to_ascii_lowercase())),
            None => None,
        };
        #[cfg(feature = "acme")]
        if crate::tls_alpn::validates(&hello) {
            return self.0.load().challenges.tls(sni.as_deref()?);
        }
        self.0.load().certs.for_sni(sni.as_deref()).cloned()
    }
}

/// The ring provider. rustls marks it deprecated because it lacks the
/// post-quantum hybrid key exchange (X25519MLKEM768) that aws-lc-rs has;
/// see ADR-G0002 for why ring stays for now.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    #[cfg(feature = "post-quantum")]
    {
        // X25519MLKEM768 first, then P-384 before X25519 and P-256: rustls'
        // own order. A classical client that sends no P-384 share pays a
        // retry and a slower exchange for it (ADR-G0004).
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }
    #[cfg(not(feature = "post-quantum"))]
    {
        Arc::new(rustls::crypto::ring::default_provider())
    }
}

/// TLS 1.2 and 1.3 with rustls' safe defaults (no CBC, no RSA key exchange,
/// no compression, no renegotiation) and ALPN `h2`, `http/1.1`, and a CA's
/// `acme-tls/1`.
pub fn server_config(
    store: Arc<ArcSwap<Snapshot>>,
    provider: Arc<CryptoProvider>,
) -> Result<ServerConfig, rustls::Error> {
    server_config_asking(store, provider, None)
}

/// [`server_config`], asking for a client certificate with `asker`.
pub(crate) fn server_config_asking(
    store: Arc<ArcSwap<Snapshot>>,
    provider: Arc<CryptoProvider>,
    asker: Option<Arc<crate::client_cert::Asker>>,
) -> Result<ServerConfig, rustls::Error> {
    let builder =
        ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
    let mut cfg = match asker {
        None => builder.with_no_client_auth(),
        Some(a) => builder.with_client_cert_verifier(a),
    }
    .with_cert_resolver(Arc::new(SniResolver(store)));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    #[cfg(feature = "acme")]
    cfg.alpn_protocols.push(crate::tls_alpn::PROTOCOL.to_vec());
    Ok(cfg)
}

/// The TLS settings of TCP routes, by the protocols (ALPN) they agree on.
/// They outlive a document, so clients resume their sessions after it.
#[derive(Debug, Default)]
pub struct RelayedTls(Mutex<HashMap<Vec<Vec<u8>>, Arc<ServerConfig>>>);

impl RelayedTls {
    /// More than a document has in use: what is left of earlier ones is
    /// dropped.
    const MOST: usize = 1024;

    pub(crate) fn config(
        &self,
        alpn: &[Vec<u8>],
        store: &Arc<ArcSwap<Snapshot>>,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<ServerConfig>, rustls::Error> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = known.get(alpn) {
            return Ok(c.clone());
        }
        let mut made = server_config(store.clone(), provider.clone())?;
        made.alpn_protocols = alpn.to_vec();
        let made = Arc::new(made);
        if known.len() >= Self::MOST {
            known.clear();
        }
        known.insert(alpn.to_vec(), made.clone());
        Ok(made)
    }
}

#[cfg(all(test, unix))]
mod credential_file_tests {
    use super::{MAX_CREDENTIAL_FILE, read_credential_file, read_regular};
    use std::path::{Path, PathBuf};

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("pgw-credential-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("tmp");
        Dir(p)
    }

    /// The read's outcome, or `None` when it is still waiting after 5 s.
    fn read_within(path: &Path) -> Option<Result<String, String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let path = path.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(
                read_credential_file(&path)
                    .map(|s| s.to_string())
                    .map_err(|e| e.to_string()),
            );
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).ok()
    }

    #[test]
    fn a_credential_file_is_read_as_text() {
        let d = tmp("text");
        let f = d.0.join("token");
        std::fs::write(&f, "s3cret\n").expect("write");
        assert_eq!(read_within(&f), Some(Ok("s3cret\n".to_owned())));
        // As large as one may be.
        std::fs::write(&f, vec![b'a'; MAX_CREDENTIAL_FILE as usize]).expect("write");
        assert_eq!(
            read_within(&f).expect("finished").expect("read").len() as u64,
            MAX_CREDENTIAL_FILE
        );
    }

    #[test]
    fn a_fifo_in_place_of_a_credential_file_is_refused_without_hanging() {
        let d = tmp("fifo");
        let fifo = d.0.join("token");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let err = read_within(&fifo)
            .expect("the read returned instead of waiting for a writer")
            .expect_err("a FIFO is refused");
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// The buffer has room for the largest file allowed from the start,
    /// so a file that grows between the look at its size and the read
    /// never makes it move (a move would leave the first bytes of a
    /// secret behind in freed memory).
    #[test]
    fn a_secret_file_is_read_into_a_buffer_that_never_has_to_grow() {
        let dir = std::env::temp_dir().join(format!("pgw-room-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("secret");
        std::fs::write(&path, b"short").expect("write");
        let (bytes, _) = read_regular(&path, 4096).expect("read");
        assert_eq!(&bytes[..], b"short");
        assert_eq!(bytes.capacity(), 4097);
        // Up to the limit, the same buffer.
        std::fs::write(&path, vec![b'x'; 4096]).expect("write");
        let (bytes, _) = read_regular(&path, 4096).expect("read");
        assert_eq!((bytes.len(), bytes.capacity()), (4096, 4097));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_oversized_or_endless_credential_file_is_refused() {
        let d = tmp("large");
        let big = d.0.join("token");
        std::fs::write(&big, vec![b'a'; MAX_CREDENTIAL_FILE as usize + 1]).expect("write");
        let err = read_within(&big)
            .expect("finished")
            .expect_err("one byte too many");
        assert!(err.contains("larger than 65536 bytes"), "{err}");
        // A device that never ends is not a regular file.
        let err = read_within(Path::new("/dev/zero"))
            .expect("finished")
            .expect_err("a device is refused");
        assert!(err.contains("not a regular file"), "{err}");
        let err = read_within(&d.0)
            .expect("finished")
            .expect_err("a folder is refused");
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn a_credential_file_that_is_not_text_is_refused_without_quoting_it() {
        let d = tmp("binary");
        let f = d.0.join("token");
        std::fs::write(&f, [b's', b'3', 0xff, 0xfe]).expect("write");
        let err = read_within(&f).expect("finished").expect_err("refused");
        assert_eq!(err, "not UTF-8 text");
    }
}
