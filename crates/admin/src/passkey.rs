//! Passkeys (WebAuthn) as a second factor next to TOTP, verified by
//! webauthn-rs (Kanidm's audited implementation; no WebAuthn code of our
//! own). Registration needs a full session that confirmed its password
//! recently; a passkey then replaces the TOTP code at sign-in. User
//! verification (PIN or biometrics on the device) is always required.
//!
//! The relying party is the panel's public URL: passkeys work only when
//! the panel is opened by a host name (browsers refuse IP addresses), over
//! HTTPS or on `localhost`.

use crate::store::{Result, Store, StoreError, now};
use sqlx::Row;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Uuid, Webauthn, WebauthnBuilder,
};

/// Passkeys per account.
pub const MAX_PER_USER: i64 = 10;
/// A started ceremony must finish within this.
pub const CEREMONY_SECS: u64 = 5 * 60;
/// Ceremonies in flight, all accounts together (each is a few hundred
/// bytes; the oldest expired ones are dropped first).
pub const MAX_CEREMONIES: usize = 1024;
/// Ceremonies one account may have in flight: whoever knows one password
/// cannot fill [`MAX_CEREMONIES`] and lock every passkey out.
pub const MAX_PER_ACCOUNT: usize = 8;
/// Longest passkey name.
pub const MAX_NAME: usize = 64;

enum Ceremony {
    Register(PasskeyRegistration),
    Authenticate(PasskeyAuthentication),
}

/// The relying party and the ceremonies in flight, keyed by session.
pub struct Passkeys {
    rp: std::result::Result<Webauthn, String>,
    pending: Mutex<HashMap<String, (Ceremony, Instant, i64)>>,
}

impl std::fmt::Debug for Passkeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passkeys(..)")
    }
}

impl Passkeys {
    /// For the panel at `public_url`; unavailable (with the reason) when the
    /// URL cannot be a relying party.
    pub fn new(public_url: &str) -> Self {
        Self {
            rp: relying_party(public_url),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Why passkeys cannot be used here, or `None`.
    pub fn unavailable(&self) -> Option<&str> {
        self.rp.as_ref().err().map(String::as_str)
    }

    fn rp(&self) -> Result<&Webauthn> {
        self.rp.as_ref().map_err(|e| StoreError::Other(e.clone()))
    }

    fn put(&self, key: &str, user: i64, c: Ceremony) -> Result<()> {
        let mut m = self.pending.lock().map_err(|_| poisoned())?;
        let ttl = Duration::from_secs(CEREMONY_SECS);
        m.retain(|_, (_, at, _)| at.elapsed() < ttl);
        if !m.contains_key(key)
            && (m.len() >= MAX_CEREMONIES
                || m.values().filter(|(_, _, u)| *u == user).count() >= MAX_PER_ACCOUNT)
        {
            return Err(StoreError::Busy);
        }
        m.insert(key.to_owned(), (c, Instant::now(), user));
        Ok(())
    }

    /// The ceremony of `key`, once: a second finish fails.
    fn take(&self, key: &str) -> Result<Option<Ceremony>> {
        let mut m = self.pending.lock().map_err(|_| poisoned())?;
        Ok(m.remove(key).and_then(|(c, at, _)| {
            (at.elapsed() < Duration::from_secs(CEREMONY_SECS)).then_some(c)
        }))
    }

    /// Ends a session's ceremony (sign-out, a new session id).
    pub fn forget(&self, session: &str) {
        if let Ok(mut m) = self.pending.lock() {
            m.remove(&format!("reg:{session}"));
            m.remove(&format!("auth:{session}"));
        }
    }

    pub fn in_flight(&self) -> usize {
        self.pending.lock().map_or(0, |m| m.len())
    }

    /// Starts adding a passkey to `user` (the browser's
    /// `navigator.credentials.create` options).
    pub async fn register_begin(
        &self,
        store: &Store,
        session: &str,
        user_id: i64,
        email: &str,
    ) -> Result<CreationChallengeResponse> {
        let rp = self.rp()?;
        if store.passkey_count(user_id).await? >= MAX_PER_USER {
            return Err(StoreError::Other(format!(
                "an account can have at most {MAX_PER_USER} passkeys; remove one first"
            )));
        }
        let handle = store.webauthn_handle(user_id).await?;
        let existing = store
            .passkeys(user_id)
            .await?
            .into_iter()
            .map(|p| p.credential.cred_id().clone())
            .collect();
        let (options, state) = rp
            .start_passkey_registration(handle, email, email, Some(existing))
            .map_err(|e| StoreError::Other(format!("passkey: {e}")))?;
        self.put(
            &format!("reg:{session}"),
            user_id,
            Ceremony::Register(state),
        )?;
        Ok(options)
    }

    /// Verifies the browser's answer and stores the new passkey.
    pub async fn register_finish(
        &self,
        store: &Store,
        session: &str,
        user_id: i64,
        name: &str,
        answer: &RegisterPublicKeyCredential,
    ) -> Result<i64> {
        let rp = self.rp()?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control)
        {
            return Err(StoreError::Other(format!(
                "give the passkey a name of 1 to {MAX_NAME} characters"
            )));
        }
        let Some(Ceremony::Register(state)) = self.take(&format!("reg:{session}"))? else {
            return Err(StoreError::Other(
                "no passkey registration in progress (or it expired); start again".into(),
            ));
        };
        let key = rp
            .finish_passkey_registration(answer, &state)
            .map_err(|e| StoreError::Other(format!("the passkey was not accepted: {e}")))?;
        store.passkey_add(user_id, name, &key).await
    }

    /// Starts signing in with one of `user`'s passkeys; `None` when the
    /// account has none.
    pub async fn sign_in_begin(
        &self,
        store: &Store,
        session: &str,
        user_id: i64,
    ) -> Result<Option<RequestChallengeResponse>> {
        let rp = self.rp()?;
        let keys: Vec<Passkey> = store
            .passkeys(user_id)
            .await?
            .into_iter()
            .map(|p| p.credential)
            .collect();
        if keys.is_empty() {
            return Ok(None);
        }
        let (options, state) = rp
            .start_passkey_authentication(&keys)
            .map_err(|e| StoreError::Other(format!("passkey: {e}")))?;
        self.put(
            &format!("auth:{session}"),
            user_id,
            Ceremony::Authenticate(state),
        )?;
        Ok(Some(options))
    }

    /// Checks the browser's signature; on success the passkey's counter is
    /// stored and its name returned. `Ok(None)`: not accepted.
    pub async fn sign_in_finish(
        &self,
        store: &Store,
        session: &str,
        user_id: i64,
        answer: &PublicKeyCredential,
    ) -> Result<Option<String>> {
        let rp = self.rp()?;
        let Some(Ceremony::Authenticate(state)) = self.take(&format!("auth:{session}"))? else {
            return Ok(None);
        };
        let Ok(result) = rp.finish_passkey_authentication(answer, &state) else {
            return Ok(None);
        };
        store.passkey_used(user_id, &result).await
    }
}

fn poisoned() -> StoreError {
    StoreError::Other("passkey state unavailable".into())
}

fn relying_party(public_url: &str) -> std::result::Result<Webauthn, String> {
    let url = Url::parse(public_url).map_err(|e| format!("the panel URL: {e}"))?;
    let Some(host) = url.domain() else {
        return Err("passkeys need the panel to be opened by a host name, not an IP address (set --public-url)".into());
    };
    if url.scheme() != "https" && host != "localhost" {
        return Err("passkeys need the panel over HTTPS".into());
    }
    let origin = Url::parse(&url.origin().ascii_serialization())
        .map_err(|e| format!("the panel URL: {e}"))?;
    WebauthnBuilder::new(host, &origin)
        .and_then(|b| b.rp_name("Ployrix Gateway").build())
        .map_err(|e| format!("passkeys: {e}"))
}

/// A stored passkey.
#[derive(Debug)]
pub struct Stored {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub credential: Passkey,
}

fn cred_key(id: &webauthn_rs::prelude::CredentialID) -> String {
    use base64::Engine;
    let bytes: &[u8] = id.as_ref();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

impl Store {
    /// The account's random WebAuthn user handle (made on first use).
    pub async fn webauthn_handle(&self, user_id: i64) -> Result<Uuid> {
        let current: Option<String> =
            sqlx::query_scalar("SELECT webauthn_handle FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        if let Some(h) = current.and_then(|h| Uuid::parse_str(&h).ok()) {
            return Ok(h);
        }
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|_| StoreError::Other("no randomness available".into()))?;
        let h = uuid_v4(b);
        sqlx::query(
            "UPDATE users SET webauthn_handle = ? WHERE id = ? AND webauthn_handle IS NULL",
        )
        .bind(h.to_string())
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        // Another request may have set it first: read the winner.
        let h: Option<String> =
            sqlx::query_scalar("SELECT webauthn_handle FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        h.and_then(|h| Uuid::parse_str(&h).ok())
            .ok_or_else(|| StoreError::Other("no such account".into()))
    }

    pub async fn passkey_count(&self, user_id: i64) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn passkeys(&self, user_id: i64) -> Result<Vec<Stored>> {
        let rows = sqlx::query(
            "SELECT id, name, created_at, last_used_at, credential FROM passkeys WHERE user_id = ? ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let json: String = r.try_get("credential")?;
                Ok(Stored {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                    created_at: r.try_get("created_at")?,
                    last_used_at: r.try_get("last_used_at")?,
                    credential: serde_json::from_str(&json)
                        .map_err(|e| StoreError::Other(format!("a stored passkey: {e}")))?,
                })
            })
            .collect()
    }

    async fn passkey_add(&self, user_id: i64, name: &str, key: &Passkey) -> Result<i64> {
        let json =
            serde_json::to_string(key).map_err(|e| StoreError::Other(format!("passkey: {e}")))?;
        let mut tx = self.pool.begin().await?;
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        if n >= MAX_PER_USER {
            return Err(StoreError::Other(format!(
                "an account can have at most {MAX_PER_USER} passkeys; remove one first"
            )));
        }
        let id = sqlx::query(
            "INSERT INTO passkeys (user_id, cred_id, name, credential, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (cred_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(cred_key(key.cred_id()))
        .bind(name)
        .bind(json)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        if id.rows_affected() == 0 {
            return Err(StoreError::Other(
                "this passkey is registered already".into(),
            ));
        }
        tx.commit().await?;
        Ok(id.last_insert_rowid())
    }

    /// Stores the counter of the passkey that signed in (only `user_id`'s
    /// own); its name, or `None` if it is not one of theirs.
    async fn passkey_used(&self, user_id: i64, r: &AuthenticationResult) -> Result<Option<String>> {
        let cred = cred_key(r.cred_id());
        let row = sqlx::query(
            "SELECT id, name, credential FROM passkeys WHERE user_id = ? AND cred_id = ?",
        )
        .bind(user_id)
        .bind(&cred)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let id: i64 = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let json: String = row.try_get("credential")?;
        let mut key: Passkey = serde_json::from_str(&json)
            .map_err(|e| StoreError::Other(format!("a stored passkey: {e}")))?;
        let updated = key
            .update_credential(r)
            .filter(|changed| *changed)
            .map(|_| serde_json::to_string(&key))
            .transpose()
            .map_err(|e| StoreError::Other(format!("passkey: {e}")))?;
        sqlx::query("UPDATE passkeys SET last_used_at = ?, credential = COALESCE(?, credential) WHERE id = ?")
            .bind(now())
            .bind(updated)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(Some(name))
    }

    /// Removes one of `user_id`'s passkeys; its name, or `None`.
    pub async fn passkey_delete(&self, user_id: i64, id: i64) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("DELETE FROM passkeys WHERE id = ? AND user_id = ? RETURNING name")
                .bind(id)
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }
}

/// A random (version 4) UUID from 16 random bytes.
fn uuid_v4(mut b: [u8; 16]) -> Uuid {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relying_party_needs_a_host_name_and_https_or_localhost() {
        assert!(
            Passkeys::new("https://admin.example.com")
                .unavailable()
                .is_none()
        );
        assert!(
            Passkeys::new("http://localhost:9443")
                .unavailable()
                .is_none()
        );
        let ip = Passkeys::new("https://127.0.0.1:9443");
        assert!(ip.unavailable().is_some_and(|r| r.contains("host name")));
        let plain = Passkeys::new("http://admin.example.com");
        assert!(plain.unavailable().is_some_and(|r| r.contains("HTTPS")));
    }

    #[test]
    fn ceremonies_are_single_use_and_bounded() {
        let p = Passkeys::new("http://localhost:1");
        // One account fills its own share, not everyone's.
        for i in 0..MAX_PER_ACCOUNT {
            p.put(&format!("auth:a{i}"), -1, Ceremony::Register(dummy_reg(&p)))
                .expect("room");
        }
        assert!(matches!(
            p.put("auth:a-more", -1, Ceremony::Register(dummy_reg(&p))),
            Err(StoreError::Busy)
        ));
        for i in 0..MAX_PER_ACCOUNT {
            assert!(p.take(&format!("auth:a{i}")).expect("take").is_some());
        }
        for i in 0..MAX_CEREMONIES {
            p.put(
                &format!("auth:{i}"),
                i as i64,
                Ceremony::Register(dummy_reg(&p)),
            )
            .expect("room");
        }
        assert!(matches!(
            p.put("auth:one-more", -2, Ceremony::Register(dummy_reg(&p))),
            Err(StoreError::Busy)
        ));
        // Replacing a session's own ceremony is always possible.
        p.put("auth:0", 0, Ceremony::Register(dummy_reg(&p)))
            .expect("same key");
        assert!(p.take("auth:0").expect("take").is_some());
        assert!(p.take("auth:0").expect("take").is_none());
        p.forget("1");
        assert_eq!(p.in_flight(), MAX_CEREMONIES - 2);
    }

    fn dummy_reg(p: &Passkeys) -> PasskeyRegistration {
        p.rp()
            .expect("rp")
            .start_passkey_registration(uuid_v4([7; 16]), "a@example.com", "a", None)
            .expect("start")
            .1
    }
}
