//! Encrypted files of any size (backup dumps), sealed in 64 KiB chunks.
//!
//! Layout: a 44-byte header (`MAGIC`, key version as big-endian u32, a
//! random 32-byte salt), then chunks of up to [`CHUNK`] plaintext bytes,
//! each followed by its 16-byte AES-256-GCM tag.
//!
//! - Every file gets its own key, HMAC-SHA256(keyring key, label || salt), so
//!   chunk nonces can simply count: 3 zero bytes, the chunk number as a
//!   big-endian u64, then 1 on the last chunk and 0 otherwise (the STREAM
//!   construction). Reordered, dropped or appended chunks, and a file cut
//!   short at a chunk boundary, all fail authentication.
//! - The header is associated data of every chunk.
//! - Only the final chunk may be shorter than [`CHUNK`], so the plaintext
//!   length follows from the file length alone ([`plaintext_len`]).

use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInOut};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::secret_box::{Keyring, SecretError};

pub const MAGIC: &[u8; 8] = b"PLXBAK\x00\x01";
pub const HEADER_LEN: usize = 8 + 4 + 32;
/// Plaintext bytes per chunk.
pub const CHUNK: usize = 64 * 1024;
pub const TAG_LEN: usize = 16;
const LABEL: &[u8] = b"ployrix:file-box:v1";

/// Whether `prefix` (the first bytes of a file) starts an encrypted file.
pub fn is_sealed(prefix: &[u8]) -> bool {
    prefix.starts_with(MAGIC)
}

/// Plaintext length of a sealed file of `stored` bytes, or `None` if no
/// sealed file has that length.
pub fn plaintext_len(stored: u64) -> Option<u64> {
    let body = stored.checked_sub(HEADER_LEN as u64)?;
    let full = (CHUNK + TAG_LEN) as u64;
    let chunks = body.div_ceil(full).max(1);
    let last = body - (chunks - 1) * full;
    (last >= TAG_LEN as u64).then(|| body - chunks * TAG_LEN as u64)
}

fn file_cipher(
    keyring: &Keyring,
    label: &[u8],
    version: u32,
    salt: &[u8],
) -> Result<Aes256Gcm, SecretError> {
    let key = keyring
        .key(version)
        .ok_or(SecretError::UnknownKeyVersion(version))?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| SecretError::Keyring("bad key length".into()))?;
    mac.update(label);
    mac.update(salt);
    let mut file_key: [u8; 32] = mac.finalize().into_bytes().into();
    let cipher = Aes256Gcm::new_from_slice(&file_key)
        .map_err(|_| SecretError::Keyring("bad key length".into()));
    file_key.zeroize();
    cipher
}

fn nonce(counter: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(last);
    n
}

/// Writer side: seals chunks in order.
pub struct Sealer {
    cipher: Aes256Gcm,
    header: [u8; HEADER_LEN],
    counter: u64,
    finished: bool,
}

impl Sealer {
    /// A new file under the keyring's current key.
    pub fn new(keyring: &Keyring) -> Result<Sealer, SecretError> {
        Self::with_label(keyring, LABEL)
    }

    /// A new file whose key is derived under `label` instead of the default
    /// (another purpose, such as `ployrix:malware-quarantine:v1`): a file
    /// sealed for one purpose does not open as another's.
    pub fn with_label(keyring: &Keyring, label: &[u8]) -> Result<Sealer, SecretError> {
        let version = keyring.current_version();
        let mut header = [0u8; HEADER_LEN];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&version.to_be_bytes());
        getrandom::fill(&mut header[12..]).map_err(|_| SecretError::Rng)?;
        Ok(Sealer {
            cipher: file_cipher(keyring, label, version, &header[12..])?,
            header,
            counter: 0,
            finished: false,
        })
    }

    /// Written before the first chunk.
    pub fn header(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    /// Encrypts `buf` (at most [`CHUNK`] bytes; only the last chunk may be
    /// shorter) in place, appending its tag.
    pub fn seal(&mut self, buf: &mut Vec<u8>, last: bool) -> Result<(), SecretError> {
        let bad = |why: &str| SecretError::Keyring(why.into());
        if self.finished {
            return Err(bad("the file is already finished"));
        }
        if buf.len() > CHUNK || (!last && buf.len() != CHUNK) {
            return Err(bad("only the last chunk may be shorter than CHUNK"));
        }
        self.cipher
            .encrypt_in_place(&nonce(self.counter, last).into(), &self.header, buf)
            .map_err(|_| SecretError::Authentication)?;
        self.counter += 1;
        self.finished = last;
        Ok(())
    }
}

/// Reader side: opens chunks in order.
pub struct Opener {
    cipher: Aes256Gcm,
    header: [u8; HEADER_LEN],
    counter: u64,
}

impl Opener {
    /// `header` is the file's first [`HEADER_LEN`] bytes.
    pub fn new(keyring: &Keyring, header: &[u8]) -> Result<Opener, SecretError> {
        Self::with_label(keyring, LABEL, header)
    }

    /// Opens a file sealed with [`Sealer::with_label`] under `label`.
    pub fn with_label(
        keyring: &Keyring,
        label: &[u8],
        header: &[u8],
    ) -> Result<Opener, SecretError> {
        let header: [u8; HEADER_LEN] = header
            .try_into()
            .ok()
            .filter(|h: &[u8; HEADER_LEN]| is_sealed(h))
            .ok_or_else(|| SecretError::Keyring("not an encrypted file".into()))?;
        let version = u32::from_be_bytes(header[8..12].try_into().expect("4 bytes"));
        Ok(Opener {
            cipher: file_cipher(keyring, label, version, &header[12..])?,
            header,
            counter: 0,
        })
    }

    pub fn key_version(&self) -> u32 {
        u32::from_be_bytes(self.header[8..12].try_into().expect("4 bytes"))
    }

    /// Decrypts one chunk (ciphertext and tag) in place.
    pub fn open(&mut self, buf: &mut Vec<u8>, last: bool) -> Result<(), SecretError> {
        self.cipher
            .decrypt_in_place(&nonce(self.counter, last).into(), &self.header, buf)
            .map_err(|_| SecretError::Authentication)?;
        self.counter += 1;
        Ok(())
    }
}

/// Seals `plain` in memory under `label` (small files such as a quarantined
/// copy; large ones are sealed chunk by chunk with [`Sealer`]).
pub fn seal_bytes(keyring: &Keyring, label: &[u8], plain: &[u8]) -> Result<Vec<u8>, SecretError> {
    let mut s = Sealer::with_label(keyring, label)?;
    let mut out =
        Vec::with_capacity(HEADER_LEN + plain.len() + (plain.len() / CHUNK + 1) * TAG_LEN);
    out.extend_from_slice(s.header());
    let mut chunks: Vec<&[u8]> = plain.chunks(CHUNK).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let n = chunks.len();
    for (i, c) in chunks.into_iter().enumerate() {
        let mut buf = c.to_vec();
        s.seal(&mut buf, i + 1 == n)?;
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

/// Opens what [`seal_bytes`] sealed under the same `label`.
pub fn open_bytes(keyring: &Keyring, label: &[u8], sealed: &[u8]) -> Result<Vec<u8>, SecretError> {
    if sealed.len() < HEADER_LEN || plaintext_len(sealed.len() as u64).is_none() {
        return Err(SecretError::Authentication);
    }
    let mut o = Opener::with_label(keyring, label, &sealed[..HEADER_LEN])?;
    let chunks: Vec<&[u8]> = sealed[HEADER_LEN..].chunks(CHUNK + TAG_LEN).collect();
    let n = chunks.len();
    let mut out = Vec::with_capacity(sealed.len());
    for (i, c) in chunks.into_iter().enumerate() {
        let mut buf = c.to_vec();
        o.open(&mut buf, i + 1 == n)?;
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal_all(k: &Keyring, plain: &[u8]) -> Vec<u8> {
        let mut s = Sealer::new(k).unwrap();
        let mut out = s.header().to_vec();
        let mut chunks: Vec<&[u8]> = plain.chunks(CHUNK).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let n = chunks.len();
        for (i, c) in chunks.into_iter().enumerate() {
            let mut buf = c.to_vec();
            s.seal(&mut buf, i + 1 == n).unwrap();
            out.extend_from_slice(&buf);
        }
        out
    }

    fn open_all(k: &Keyring, file: &[u8]) -> Result<Vec<u8>, SecretError> {
        let mut o = Opener::new(k, &file[..HEADER_LEN.min(file.len())])?;
        let body = &file[HEADER_LEN..];
        let chunks: Vec<&[u8]> = body.chunks(CHUNK + TAG_LEN).collect();
        let n = chunks.len();
        let mut out = Vec::new();
        for (i, c) in chunks.into_iter().enumerate() {
            let mut buf = c.to_vec();
            o.open(&mut buf, i + 1 == n)?;
            out.extend_from_slice(&buf);
        }
        Ok(out)
    }

    #[test]
    fn labelled_files_open_only_under_their_label() {
        let k = Keyring::generate().unwrap();
        let plain = vec![9u8; CHUNK + 5];
        let sealed = seal_bytes(&k, b"ployrix:malware-quarantine:v1", &plain).unwrap();
        assert!(!sealed.windows(16).any(|w| w == &plain[..16]));
        assert_eq!(
            open_bytes(&k, b"ployrix:malware-quarantine:v1", &sealed).unwrap(),
            plain
        );
        assert_eq!(
            open_bytes(&k, LABEL, &sealed),
            Err(SecretError::Authentication)
        );
        assert_eq!(open_all(&k, &sealed), Err(SecretError::Authentication));
        let empty = seal_bytes(&k, b"x", b"").unwrap();
        assert_eq!(open_bytes(&k, b"x", &empty).unwrap(), b"");
        assert!(open_bytes(&k, b"x", &sealed[..10]).is_err());
    }

    #[test]
    fn roundtrip_and_lengths_at_chunk_boundaries() {
        let k = Keyring::generate().unwrap();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 7] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let file = seal_all(&k, &plain);
            assert!(is_sealed(&file));
            assert_eq!(plaintext_len(file.len() as u64), Some(len as u64), "{len}");
            assert_eq!(open_all(&k, &file).unwrap(), plain, "{len}");
        }
        assert_eq!(plaintext_len(HEADER_LEN as u64 + 3), None);
        assert_eq!(plaintext_len(3), None);
    }

    #[test]
    fn tampering_truncation_and_wrong_keys_fail() {
        let k = Keyring::generate().unwrap();
        let plain = vec![7u8; 2 * CHUNK + 10];
        let file = seal_all(&k, &plain);

        let mut flipped = file.clone();
        flipped[HEADER_LEN + CHUNK + 40] ^= 1;
        assert_eq!(open_all(&k, &flipped), Err(SecretError::Authentication));

        // Cut at a chunk boundary: the new last chunk was not sealed as last.
        let cut = &file[..HEADER_LEN + 2 * (CHUNK + TAG_LEN)];
        assert_eq!(open_all(&k, cut), Err(SecretError::Authentication));

        // Swapped chunks.
        let mut swapped = file[..HEADER_LEN].to_vec();
        let c = CHUNK + TAG_LEN;
        swapped.extend_from_slice(&file[HEADER_LEN + c..HEADER_LEN + 2 * c]);
        swapped.extend_from_slice(&file[HEADER_LEN..HEADER_LEN + c]);
        swapped.extend_from_slice(&file[HEADER_LEN + 2 * c..]);
        assert_eq!(open_all(&k, &swapped), Err(SecretError::Authentication));

        // A different salt in the header derives a different file key.
        let mut salted = file.clone();
        salted[20] ^= 1;
        assert_eq!(open_all(&k, &salted), Err(SecretError::Authentication));

        let other = Keyring::generate().unwrap();
        assert_eq!(open_all(&other, &file), Err(SecretError::Authentication));
        assert!(Opener::new(&k, b"PGDMP not ours").is_err());
    }

    #[test]
    fn old_keys_keep_opening_after_rotation() {
        let mut k = Keyring::generate().unwrap();
        let old = seal_all(&k, b"before");
        k.rotate().unwrap();
        let new = seal_all(&k, b"after");
        assert_eq!(
            Opener::new(&k, &new[..HEADER_LEN]).unwrap().key_version(),
            2
        );
        assert_eq!(open_all(&k, &old).unwrap(), b"before");
        assert_eq!(open_all(&k, &new).unwrap(), b"after");
    }

    #[test]
    fn sealer_refuses_misuse() {
        let k = Keyring::generate().unwrap();
        let mut s = Sealer::new(&k).unwrap();
        assert!(
            s.seal(&mut vec![0; 10], false).is_err(),
            "short middle chunk"
        );
        assert!(s.seal(&mut vec![0; CHUNK + 1], true).is_err(), "oversized");
        s.seal(&mut vec![0; 10], true).unwrap();
        assert!(s.seal(&mut vec![0; 10], true).is_err(), "after the last");
    }
}
