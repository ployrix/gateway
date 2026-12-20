//! Envelope for sensitive values at rest (app secrets, kubeconfigs).
//!
//! - AES-256-GCM with a fresh random 96-bit nonce per encryption.
//! - Associated data binds the ciphertext to `scope|name|key_version`, so a
//!   value cannot be swapped into another secret's row or replayed under a
//!   different key version without failing authentication.
//! - The master keyring lives in a file separate from the database (mode
//!   0600). Each line is `v<N> <64 hex chars>`; the highest version
//!   encrypts, every listed version can decrypt (rotation).

use std::{collections::BTreeMap, fmt};

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};

use zeroize::Zeroize;

use crate::SecurityError;

pub const NONCE_LEN: usize = 12;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretError {
    #[error("keyring is invalid: {0}")]
    Keyring(String),
    #[error("no key with version {0} in the keyring")]
    UnknownKeyVersion(u32),
    #[error("ciphertext failed authentication (tampered, wrong key or wrong scope)")]
    Authentication,
    #[error("random number generator failed")]
    Rng,
}

impl From<SecurityError> for SecretError {
    fn from(_: SecurityError) -> Self {
        SecretError::Rng
    }
}

/// Encrypted value as stored in the database.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub key_version: u32,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("key_version", &self.key_version)
            .field("len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Set of master keys; never printed (no Debug with key material).
pub struct Keyring {
    keys: BTreeMap<u32, [u8; 32]>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Drop for Keyring {
    fn drop(&mut self) {
        for k in self.keys.values_mut() {
            k.zeroize();
        }
    }
}

fn aad(scope: &str, name: &str, version: u32) -> Vec<u8> {
    format!("ployrix:v1|{scope}|{name}|{version}").into_bytes()
}

impl Keyring {
    /// A new keyring with one random key (version 1).
    pub fn generate() -> Result<Keyring, SecretError> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|_| SecretError::Rng)?;
        Ok(Keyring {
            keys: BTreeMap::from([(1, k)]),
        })
    }

    pub fn parse(text: &str) -> Result<Keyring, SecretError> {
        let mut keys = BTreeMap::new();
        for (i, line) in text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
        {
            let bad = |why: &str| SecretError::Keyring(format!("line {}: {why}", i + 1));
            let (v, hexkey) = line
                .trim()
                .split_once(' ')
                .ok_or_else(|| bad("expected `v<N> <hex>`"))?;
            let version: u32 = v
                .strip_prefix('v')
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| bad("bad version"))?;
            let bytes = hex::decode(hexkey.trim()).map_err(|_| bad("key is not hex"))?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| bad("key must be 32 bytes"))?;
            if keys.insert(version, key).is_some() {
                return Err(bad("duplicate version"));
            }
        }
        if keys.is_empty() {
            return Err(SecretError::Keyring("no keys".into()));
        }
        Ok(Keyring { keys })
    }

    pub fn serialize(&self) -> String {
        self.keys
            .iter()
            .map(|(v, k)| format!("v{v} {}\n", hex::encode(k)))
            .collect()
    }

    pub fn current_version(&self) -> u32 {
        *self
            .keys
            .keys()
            .next_back()
            .expect("keyring is never empty")
    }

    /// Adds a new key that becomes the current one. Old keys stay for decryption.
    pub fn rotate(&mut self) -> Result<u32, SecretError> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|_| SecretError::Rng)?;
        let v = self.current_version() + 1;
        self.keys.insert(v, k);
        Ok(v)
    }

    /// Removes all keys older than the current one (after re-encryption).
    pub fn prune(&mut self) {
        let current = self.current_version();
        self.keys.retain(|v, _| *v == current);
    }

    pub(crate) fn key(&self, version: u32) -> Option<&[u8; 32]> {
        self.keys.get(&version)
    }

    fn cipher(&self, version: u32) -> Result<Aes256Gcm, SecretError> {
        let key = self
            .keys
            .get(&version)
            .ok_or(SecretError::UnknownKeyVersion(version))?;
        Aes256Gcm::new_from_slice(key).map_err(|_| SecretError::Keyring("bad key length".into()))
    }

    pub fn seal(&self, scope: &str, name: &str, plaintext: &[u8]) -> Result<Sealed, SecretError> {
        let version = self.current_version();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SecretError::Rng)?;
        let aad = aad(scope, name, version);
        let ciphertext = self
            .cipher(version)?
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecretError::Authentication)?;
        Ok(Sealed {
            key_version: version,
            nonce,
            ciphertext,
        })
    }

    pub fn open(&self, scope: &str, name: &str, sealed: &Sealed) -> Result<Vec<u8>, SecretError> {
        let aad = aad(scope, name, sealed.key_version);
        self.cipher(sealed.key_version)?
            .decrypt(
                &sealed.nonce.into(),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SecretError::Authentication)
    }

    /// A key for one purpose, derived from the current master key as
    /// HMAC-SHA256(master, label) (as `file_box` derives file keys). It
    /// changes when the master key is rotated. Label example:
    /// `b"ployrix:passkey-login-challenge:v1"`.
    pub fn derive_key(&self, label: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, KeyInit, Mac};
        let master = self
            .keys
            .get(&self.current_version())
            .expect("keyring is never empty");
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(master)
            .expect("HMAC accepts any key length");
        mac.update(label);
        mac.finalize().into_bytes().into()
    }

    /// Re-encrypt under the current key (used by rotation).
    pub fn reseal(&self, scope: &str, name: &str, sealed: &Sealed) -> Result<Sealed, SecretError> {
        let plain = self.open(scope, name, sealed)?;
        self.seal(scope, name, &plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_depend_on_label_and_master_key() {
        let k = Keyring::generate().unwrap();
        assert_eq!(k.derive_key(b"a"), k.derive_key(b"a"));
        assert_ne!(k.derive_key(b"a"), k.derive_key(b"b"));
        let other = Keyring::generate().unwrap();
        assert_ne!(k.derive_key(b"a"), other.derive_key(b"a"));
    }

    #[test]
    fn roundtrip_and_unique_nonces() {
        let k = Keyring::generate().unwrap();
        let a = k.seal("app:1", "DB_PASSWORD", b"hunter2").unwrap();
        let b = k.seal("app:1", "DB_PASSWORD", b"hunter2").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
        assert_eq!(k.open("app:1", "DB_PASSWORD", &a).unwrap(), b"hunter2");
    }

    #[test]
    fn tampering_and_scope_swaps_fail() {
        let k = Keyring::generate().unwrap();
        let s = k.seal("app:1", "A", b"secret").unwrap();
        let mut flipped = s.clone();
        flipped.ciphertext[0] ^= 1;
        assert_eq!(
            k.open("app:1", "A", &flipped),
            Err(SecretError::Authentication)
        );
        assert_eq!(
            k.open("app:2", "A", &s),
            Err(SecretError::Authentication),
            "moved to another app"
        );
        assert_eq!(
            k.open("app:1", "B", &s),
            Err(SecretError::Authentication),
            "renamed"
        );
        let mut wrong_version = s.clone();
        wrong_version.key_version = 99;
        assert_eq!(
            k.open("app:1", "A", &wrong_version),
            Err(SecretError::UnknownKeyVersion(99))
        );
        let other = Keyring::generate().unwrap();
        assert_eq!(
            other.open("app:1", "A", &s),
            Err(SecretError::Authentication),
            "wrong master key"
        );
    }

    #[test]
    fn rotation_keeps_old_values_readable_until_resealed() {
        let mut k = Keyring::generate().unwrap();
        let old = k.seal("s", "n", b"v").unwrap();
        assert_eq!(k.rotate().unwrap(), 2);
        assert_eq!(k.open("s", "n", &old).unwrap(), b"v");
        let new = k.reseal("s", "n", &old).unwrap();
        assert_eq!(new.key_version, 2);
        k.prune();
        assert_eq!(k.open("s", "n", &new).unwrap(), b"v");
        assert_eq!(
            k.open("s", "n", &old),
            Err(SecretError::UnknownKeyVersion(1))
        );
    }

    #[test]
    fn keyring_file_format() {
        let mut k = Keyring::generate().unwrap();
        k.rotate().unwrap();
        let text = k.serialize();
        let parsed = Keyring::parse(&text).unwrap();
        assert_eq!(parsed.current_version(), 2);
        assert!(
            !format!("{parsed:?}").contains(&text[3..10]),
            "Debug never prints key material"
        );
        for bad in [
            "",
            "v1 zz",
            "1 00",
            &format!("v1 {}\nv1 {}", "00".repeat(32), "00".repeat(32)),
            "v1 0011",
        ] {
            assert!(Keyring::parse(bad).is_err(), "{bad:?}");
        }
    }
}
