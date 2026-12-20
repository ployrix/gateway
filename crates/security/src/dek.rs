//! Data encryption keys for sealed backup archives. Each archive gets a fresh
//! one-key [`Keyring`]; it is stored only wrapped (sealed under the backup key
//! with a label naming the archive, so a wrap cannot be moved to another archive).

use zeroize::Zeroize;

use crate::{
    file_box::{open_bytes, seal_bytes},
    secret_box::{Keyring, SecretError},
};

/// Seals `dek` under `backup_key`; `label` names the archive.
pub fn wrap(backup_key: &Keyring, label: &[u8], dek: &Keyring) -> Result<Vec<u8>, SecretError> {
    let mut text = dek.serialize().into_bytes();
    let sealed = seal_bytes(backup_key, label, &text);
    text.zeroize();
    sealed
}

/// Opens a data key wrapped by [`wrap`]. A wrong backup key, label or a
/// changed byte is [`SecretError::Authentication`].
pub fn unwrap(backup_key: &Keyring, label: &[u8], sealed: &[u8]) -> Result<Keyring, SecretError> {
    let mut text = open_bytes(backup_key, label, sealed)?;
    let parsed = std::str::from_utf8(&text)
        .map_err(|_| SecretError::Authentication)
        .and_then(Keyring::parse);
    text.zeroize();
    parsed
}

/// Argon2id cost of a passphrase wrap (memory in KiB, passes, lanes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

/// What exports use: 64 MiB, 3 passes, 1 lane.
pub const EXPORT_KDF: KdfParams = KdfParams {
    m: 64 * 1024,
    t: 3,
    p: 1,
};

/// The most an archive from elsewhere may ask of this host when its
/// passphrase is tried: the numbers are the archive's, so they are bounded.
pub const MAX_KDF: KdfParams = KdfParams {
    m: 256 * 1024,
    t: 10,
    p: 4,
};

/// Length of the random salt of a passphrase wrap.
pub const SALT_LEN: usize = 16;

/// A fresh random salt.
pub fn new_salt() -> Result<[u8; SALT_LEN], SecretError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| SecretError::Rng)?;
    Ok(salt)
}

/// The key a passphrase gives (Argon2id), as a one-key keyring. CPU and
/// memory heavy: call it from a blocking thread.
fn passphrase_key(
    passphrase: &str,
    params: KdfParams,
    salt: &[u8],
) -> Result<Keyring, SecretError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    if params.m > MAX_KDF.m
        || params.t > MAX_KDF.t
        || params.p > MAX_KDF.p
        || params.m < 8 * params.p
        || salt.len() < 8
        || salt.len() > 64
    {
        return Err(SecretError::Keyring(
            "the passphrase parameters are outside what this server accepts".into(),
        ));
    }
    let p = Params::new(params.m, params.t, params.p, Some(32))
        .map_err(|_| SecretError::Keyring("invalid Argon2 parameters".into()))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| SecretError::Keyring("the passphrase could not be processed".into()))?;
    let mut text = format!("v1 {}\n", hex::encode(key));
    key.zeroize();
    let ring = Keyring::parse(&text);
    text.zeroize();
    ring
}

/// Seals `dek` under a key made from `passphrase`; `label` names the archive
/// and the wrap.
pub fn wrap_with_passphrase(
    passphrase: &str,
    params: KdfParams,
    salt: &[u8],
    label: &[u8],
    dek: &Keyring,
) -> Result<Vec<u8>, SecretError> {
    wrap(&passphrase_key(passphrase, params, salt)?, label, dek)
}

/// Opens a data key wrapped by [`wrap_with_passphrase`]. A wrong passphrase,
/// salt, label or a changed byte is [`SecretError::Authentication`].
pub fn unwrap_with_passphrase(
    passphrase: &str,
    params: KdfParams,
    salt: &[u8],
    label: &[u8],
    sealed: &[u8],
) -> Result<Keyring, SecretError> {
    unwrap(&passphrase_key(passphrase, params, salt)?, label, sealed)
}

/// A passphrase for an export: 30 characters of 32 symbols (150 bits) in
/// six groups, without letters that look alike.
pub fn generate_passphrase() -> Result<String, SecretError> {
    const SYMBOLS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 30];
    getrandom::fill(&mut b).map_err(|_| SecretError::Rng)?;
    let mut out = String::with_capacity(35);
    for (i, byte) in b.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(SYMBOLS[usize::from(byte & 31)]));
    }
    b.zeroize();
    Ok(out)
}

/// Bytes that are overwritten with zeros when dropped (the plaintext of
/// `secrets.plx` while it is built and sealed).
#[derive(Default)]
pub struct Scrubbed(pub Vec<u8>);

impl Drop for Scrubbed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Scrubbed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scrubbed(***)")
    }
}

/// Overwrites a string's bytes with zeros and empties it.
pub fn scrub_string(s: &mut String) {
    s.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_key_unwraps_only_with_its_backup_key_and_archive_label() {
        let backup = Keyring::generate().unwrap();
        let dek = Keyring::generate().unwrap();
        let wrapped = wrap(&backup, b"ployrix:org-backup-dek:v1:a", &dek).unwrap();
        let back = unwrap(&backup, b"ployrix:org-backup-dek:v1:a", &wrapped).unwrap();
        assert_eq!(back.serialize(), dek.serialize());
        // Another archive's label, another backup key, a changed byte.
        assert!(unwrap(&backup, b"ployrix:org-backup-dek:v1:b", &wrapped).is_err());
        assert!(
            unwrap(
                &Keyring::generate().unwrap(),
                b"ployrix:org-backup-dek:v1:a",
                &wrapped
            )
            .is_err()
        );
        let mut bad = wrapped.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(unwrap(&backup, b"ployrix:org-backup-dek:v1:a", &bad).is_err());
        // The wrap does not contain the key.
        let hex = dek.serialize();
        let key_hex = hex.split_whitespace().nth(1).unwrap();
        assert!(!String::from_utf8_lossy(&wrapped).contains(key_hex));
    }

    #[test]
    fn a_passphrase_wrap_opens_only_with_the_passphrase_salt_and_label() {
        let dek = Keyring::generate().unwrap();
        let salt = new_salt().unwrap();
        // Small parameters keep the test quick; the bounds are checked below.
        let kdf = KdfParams { m: 64, t: 1, p: 1 };
        let wrapped = wrap_with_passphrase("a long enough phrase", kdf, &salt, b"l", &dek).unwrap();
        let back =
            unwrap_with_passphrase("a long enough phrase", kdf, &salt, b"l", &wrapped).unwrap();
        assert_eq!(back.serialize(), dek.serialize());
        for (pass, salt, label) in [
            ("another long enough phrase", salt, &b"l"[..]),
            ("a long enough phrase", new_salt().unwrap(), &b"l"[..]),
            ("a long enough phrase", salt, &b"other"[..]),
        ] {
            assert!(unwrap_with_passphrase(pass, kdf, &salt, label, &wrapped).is_err());
        }
    }

    #[test]
    fn hostile_passphrase_parameters_are_refused_before_any_work() {
        let salt = new_salt().unwrap();
        let dek = Keyring::generate().unwrap();
        for bad in [
            KdfParams {
                m: 4 * 1024 * 1024,
                t: 1,
                p: 1,
            },
            KdfParams {
                m: 1024,
                t: 1000,
                p: 1,
            },
            KdfParams {
                m: 1024,
                t: 1,
                p: 64,
            },
            KdfParams { m: 1, t: 1, p: 1 },
        ] {
            assert!(
                wrap_with_passphrase("x", bad, &salt, b"l", &dek).is_err(),
                "{bad:?}"
            );
        }
        assert!(wrap_with_passphrase("x", EXPORT_KDF, &[1, 2, 3], b"l", &dek).is_err());
    }

    #[test]
    fn generated_passphrases_are_long_and_different() {
        let (a, b) = (
            generate_passphrase().unwrap(),
            generate_passphrase().unwrap(),
        );
        assert_eq!(a.len(), 35);
        assert_eq!(a.split('-').count(), 6);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c == '-' || c.is_ascii_alphanumeric()));
    }

    #[test]
    fn scrubbed_strings_are_emptied() {
        let mut s = String::from("hunter2");
        scrub_string(&mut s);
        assert!(s.is_empty());
        assert_eq!(format!("{:?}", Scrubbed(b"x".to_vec())), "Scrubbed(***)");
    }
}
