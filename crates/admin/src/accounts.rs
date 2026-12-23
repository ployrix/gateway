//! Accounts, passwords, TOTP, recovery codes, sessions, sign-in throttling,
//! password-reset tokens and API tokens. Every secret is stored hashed
//! (passwords: Argon2id; tokens and codes: SHA-256) or sealed (TOTP
//! secrets).

use crate::rbac::{Permission, Role};
use crate::store::{Result, Store, StoreError, User, now};
use ployrix_security as sec;
use sqlx::Row;

/// A session ends after this long without a request.
pub const IDLE_SECS: i64 = 30 * 60;
/// And after this long in any case.
pub const ABSOLUTE_SECS: i64 = 12 * 60 * 60;
/// A session waiting for its second factor lives this long.
pub const MFA_PENDING_SECS: i64 = 5 * 60;
/// Sensitive operations need the password (or a code) again after this.
pub const REAUTH_SECS: i64 = 10 * 60;
/// Password-reset links expire after this.
pub const RESET_SECS: i64 = 15 * 60;
/// Failed attempts per key before it is blocked.
pub const MAX_FAILURES: i64 = 5;
/// The account of a terminal-mode installation (no web panel): requests
/// on root's socket (`serve --root-socket`) act as it, and nothing else
/// does. It has no token, no session and never signs in with a password;
/// the address is reserved (no one else can be given it) and the account
/// is not managed like a person's (`web::api::not_terminal`).
pub const TERMINAL_ACCOUNT: &str = "terminal@ployrix-gateway.local";

/// Whether `email` is [`TERMINAL_ACCOUNT`] (case and spaces ignored).
pub fn is_terminal_account(email: &str) -> bool {
    email.trim().eq_ignore_ascii_case(TERMINAL_ACCOUNT)
}

/// Second factors, sessions and API tokens of an account are gone.
async fn mfa_reset_in(tx: &mut sqlx::SqliteConnection, user_id: i64) -> Result<()> {
    sqlx::query("UPDATE users SET totp_sealed = NULL, totp_pending_sealed = NULL, totp_pending_at = NULL, totp_last_step = NULL WHERE id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM passkeys WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now())
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// After a change in `tx` (its write already made, so concurrent changes
/// are serialized behind it): whether an enabled owner is left and, when
/// the change was to a person's owner (`person`), an enabled owner account
/// of a person. The terminal account (root's socket, in panel mode too)
/// signs in to no panel, so two people demoting, disabling or removing
/// each other cannot both succeed because it is there.
pub async fn owners_left(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    person: bool,
) -> Result<bool> {
    let owners: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'owner' AND disabled = 0")
            .fetch_one(&mut **tx)
            .await?;
    if owners == 0 {
        return Ok(false);
    }
    if !person {
        return Ok(true);
    }
    let people: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE role = 'owner' AND disabled = 0 AND lower(trim(email)) <> ?",
    )
    .bind(TERMINAL_ACCOUNT)
    .fetch_one(&mut **tx)
    .await?;
    Ok(people > 0)
}

/// A key that guards a secret (a password, a code) keeps its failures until
/// it has been quiet this long or a success clears it. With the blocks
/// below, a key that keeps failing gets about a hundred tries a day.
pub const FAILURE_MEMORY_SECS: i64 = 24 * 60 * 60;
/// A key that only limits how often something is asked for (reset mails)
/// forgets after this long without a request.
pub const FAILURE_WINDOW_SECS: i64 = 15 * 60;
/// Longest block after repeated failures.
pub const MAX_BLOCK_SECS: i64 = 15 * 60;
/// Failed sign-ins of one account, from every address together, after
/// which each further sign-in to it waits [`account_delay_secs`] first.
/// Addresses are blocked one by one (see `web::auth::login`); this only
/// slows a guesser who has many, and never refuses the right password.
pub const ACCOUNT_SLOW_AFTER: i64 = 20;
/// The longest such wait.
pub const ACCOUNT_SLOW_MAX_SECS: i64 = 8;
/// A new authenticator secret must be confirmed within this.
pub const TOTP_PENDING_SECS: i64 = 10 * 60;
/// Longest email address (RFC 5321 path limit); longer input is refused
/// before it is looked up, counted or written anywhere.
pub const MAX_EMAIL_BYTES: usize = 254;
pub const RECOVERY_CODES: usize = 10;
/// Audit entries are kept this long (400 days), then pruned.
pub const AUDIT_KEEP_SECS: i64 = 400 * 86_400;

const TOTP_SCOPE: &str = "totp";

fn rng() -> StoreError {
    StoreError::Other("no randomness available".into())
}

/// Why a password is refused, or `None`. Long passphrases are welcome; the
/// limits are about guessability, not composition rules (NIST SP 800-63B).
pub fn password_problem(password: &str, email: &str) -> Option<&'static str> {
    let chars = password.chars().count();
    if chars < 12 {
        return Some("use at least 12 characters (a passphrase of several words is best)");
    }
    if password.len() > 1024 {
        return Some("use at most 1024 bytes");
    }
    if password.chars().any(char::is_control) {
        return Some("control characters are not allowed");
    }
    let lower = password.to_lowercase();
    let mut distinct: Vec<char> = lower.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 5 {
        return Some("too few different characters");
    }
    let local = email.split('@').next().unwrap_or("").to_lowercase();
    if local.len() >= 4 && lower.contains(&local) {
        return Some("do not use your email address in the password");
    }
    // Passwords that are mostly a well-known word or sequence.
    const COMMON: [&str; 16] = [
        "password", "passw0rd", "qwerty", "azerty", "123456", "654321", "abcdef", "letmein",
        "welcome", "iloveyou", "admin", "ployrix", "gateway", "monkey", "dragon", "111111",
    ];
    let mut rest = lower.clone();
    for c in COMMON {
        rest = rest.replace(c, "");
    }
    let rest: String = rest.chars().filter(|c| c.is_alphanumeric()).collect();
    if rest.chars().count() < 6 {
        return Some("this password is too common; choose an unusual passphrase");
    }
    if is_sequence(&lower) {
        return Some("a keyboard or number sequence is easy to guess");
    }
    None
}

/// Mostly runs (`abcd`, `4321`, `7890`) or repeats: easy to guess however
/// long.
fn is_sequence(s: &str) -> bool {
    let b: Vec<u8> = s.bytes().filter(u8::is_ascii_alphanumeric).collect();
    if b.len() < 8 {
        return false;
    }
    let step = |a: u8, c: u8| {
        let d = c.wrapping_sub(a);
        d == 0 || d == 1 || d == 255 || (a == b'9' && c == b'0') || (a == b'0' && c == b'9')
    };
    let runs = b.windows(2).filter(|w| step(w[0], w[1])).count();
    runs * 10 >= (b.len() - 1) * 8
}

/// Seconds a sign-in to an account waits before its password is checked,
/// given the account's failed sign-ins from every address together: none
/// up to [`ACCOUNT_SLOW_AFTER`], then one second more for every twenty
/// further failures, up to [`ACCOUNT_SLOW_MAX_SECS`].
pub fn account_delay_secs(failures: i64) -> i64 {
    if failures <= ACCOUNT_SLOW_AFTER {
        return 0;
    }
    (1 + (failures - ACCOUNT_SLOW_AFTER) / 20).min(ACCOUNT_SLOW_MAX_SECS)
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && email.len() <= MAX_EMAIL_BYTES
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && email
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>\"'`\\,;".contains(&b))
}

impl Store {
    pub async fn user_count(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn owner_count(&self) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'owner' AND disabled = 0")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        let rows = sqlx::query("SELECT * FROM users ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(User::from_row).collect()
    }

    pub async fn user(&self, id: i64) -> Result<Option<User>> {
        let r = sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        r.as_ref().map(User::from_row).transpose()
    }

    pub async fn user_by_email(&self, email: &str) -> Result<Option<User>> {
        let r = sqlx::query("SELECT * FROM users WHERE email = ?")
            .bind(email.trim())
            .fetch_optional(&self.pool)
            .await?;
        r.as_ref().map(User::from_row).transpose()
    }

    /// A new account; the password must pass [`password_problem`].
    pub async fn create_user(&self, email: &str, password: &str, role: Role) -> Result<User> {
        if is_terminal_account(email) {
            return Err(StoreError::Other(format!(
                "{TERMINAL_ACCOUNT} is reserved for terminal management"
            )));
        }
        self.insert_user(email, password, role, false)
            .await?
            .ok_or_else(|| StoreError::Other("the new account vanished".into()))
    }

    /// The first account, an owner: created only while there is no account
    /// at all, and `None` otherwise. The check and the insert are one
    /// statement, so of several first-run setups arriving together exactly
    /// one makes an account.
    pub async fn create_first_owner(&self, email: &str, password: &str) -> Result<Option<User>> {
        if is_terminal_account(email) {
            return Err(StoreError::Other(format!(
                "{TERMINAL_ACCOUNT} is reserved for terminal management"
            )));
        }
        self.insert_user(email, password, Role::Owner, true).await
    }

    /// The terminal-mode owner account, created when missing: a random
    /// password nobody sees (and [`Self::check_password`] refuses it
    /// anyway) and a random second factor nobody holds.
    ///
    /// An account that has the reserved address already is made the
    /// terminal account, whatever it was before (someone's own account
    /// from an earlier version, a disabled or demoted one): an enabled
    /// owner with a password nobody knows, and without anything that
    /// could act as it from elsewhere. Its sessions, passkeys, reset
    /// links, API tokens and recovery codes are deleted, and its second
    /// factor (an authenticator someone may still hold, an enrolment
    /// under way) is replaced by a new random one, all in one
    /// transaction. This is what `repair` restores.
    pub async fn ensure_terminal_account(&self) -> Result<User> {
        let pw = zeroize::Zeroizing::new(sec::random_token().map_err(|_| rng())?);
        let u = match self.user_by_email(TERMINAL_ACCOUNT).await? {
            Some(u) => {
                let random = pw.to_string();
                let hash = self
                    .limits
                    .argon2
                    .run(move || sec::hash_password(&random))
                    .await?
                    .map_err(|e| StoreError::Other(e.to_string()))?;
                let sealed = self.new_totp_sealed(u.id)?;
                let mut tx = self.pool.begin().await?;
                sqlx::query("UPDATE users SET role = 'owner', disabled = 0, password_hash = ?, password_changed_at = ?, totp_sealed = ?, totp_pending_sealed = NULL, totp_pending_at = NULL, totp_last_step = ? WHERE id = ?")
                    .bind(hash)
                    .bind(now())
                    .bind(sealed)
                    .bind(sec::totp::step_at(now()))
                    .bind(u.id)
                    .execute(&mut *tx)
                    .await?;
                for delete in [
                    "DELETE FROM sessions WHERE user_id = ?",
                    "DELETE FROM passkeys WHERE user_id = ?",
                    "DELETE FROM reset_tokens WHERE user_id = ?",
                    "DELETE FROM api_tokens WHERE user_id = ?",
                    "DELETE FROM recovery_codes WHERE user_id = ?",
                ] {
                    sqlx::query(delete).bind(u.id).execute(&mut *tx).await?;
                }
                tx.commit().await?;
                return self
                    .user(u.id)
                    .await?
                    .ok_or_else(|| StoreError::Other("the terminal account vanished".into()));
            }
            None => self
                .insert_user(TERMINAL_ACCOUNT, &pw, Role::Owner, false)
                .await?
                .ok_or_else(|| StoreError::Other("the terminal account vanished".into()))?,
        };
        let sealed = self.new_totp_sealed(u.id)?;
        sqlx::query("UPDATE users SET totp_sealed = ?, totp_last_step = ? WHERE id = ?")
            .bind(sealed)
            .bind(sec::totp::step_at(now()))
            .bind(u.id)
            .execute(&self.pool)
            .await?;
        self.user(u.id)
            .await?
            .ok_or_else(|| StoreError::Other("the terminal account vanished".into()))
    }

    /// A new random TOTP secret for `user_id`, sealed; the secret itself
    /// is shown to nobody.
    fn new_totp_sealed(&self, user_id: i64) -> Result<String> {
        let secret = zeroize::Zeroizing::new(sec::totp::new_secret().map_err(|_| rng())?);
        self.seal(TOTP_SCOPE, &user_id.to_string(), &secret[..])
    }

    async fn insert_user(
        &self,
        email: &str,
        password: &str,
        role: Role,
        only_first: bool,
    ) -> Result<Option<User>> {
        let email = email.trim();
        if !valid_email(email) {
            return Err(StoreError::Other(format!(
                "{email:?} is not an email address"
            )));
        }
        if let Some(p) = password_problem(password, email) {
            return Err(StoreError::Other(format!("password refused: {p}")));
        }
        let pw = password.to_owned();
        let hash = self
            .limits
            .argon2
            .run(move || sec::hash_password(&pw))
            .await?
            .map_err(|e| StoreError::Other(e.to_string()))?;
        let t = now();
        let sql = if only_first {
            "INSERT INTO users (email, password_hash, role, created_at, password_changed_at) SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users) RETURNING id"
        } else {
            "INSERT INTO users (email, password_hash, role, created_at, password_changed_at) VALUES (?, ?, ?, ?, ?) RETURNING id"
        };
        let id: Option<i64> = sqlx::query_scalar(sql)
            .bind(email)
            .bind(hash)
            .bind(role.as_str())
            .bind(t)
            .bind(t)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| match &e {
                sqlx::Error::Database(d) if d.is_unique_violation() => {
                    StoreError::Other(format!("an account for {email} exists already"))
                }
                _ => e.into(),
            })?;
        let Some(id) = id else {
            return Ok(None);
        };
        self.user(id)
            .await?
            .map(Some)
            .ok_or_else(|| StoreError::Other("the new account vanished".into()))
    }

    /// Whether `password` is the account's; runs Argon2 even for unknown
    /// accounts so timing does not tell them apart.
    pub async fn check_password(&self, email: &str, password: &str) -> Result<Option<User>> {
        let row = sqlx::query("SELECT * FROM users WHERE email = ?")
            .bind(email.trim())
            .fetch_optional(&self.pool)
            .await?;
        let hash: String = match &row {
            Some(r) => r.try_get("password_hash")?,
            None => sec::dummy_password_hash().to_owned(),
        };
        let pw = password.to_owned();
        let ok = self
            .limits
            .argon2
            .run(move || sec::verify_password(&pw, &hash))
            .await?;
        match row {
            Some(r) if ok => {
                let u = User::from_row(&r)?;
                // The terminal account acts on root's socket only: it has
                // no password anyone knows, and one set behind the panel's
                // back signs nobody in.
                Ok((!u.disabled && !is_terminal_account(&u.email)).then_some(u))
            }
            _ => Ok(None),
        }
    }

    /// Marks the account's current password as found in the breached-
    /// password corpus (the panel then asks for a new one).
    pub async fn mark_password_breached(&self, user_id: i64) -> Result<()> {
        sqlx::query("UPDATE users SET password_breached = 1 WHERE id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Sets a new password and ends every session and reset link of the
    /// account and revokes its API tokens (MFA stays as it is): whoever
    /// held the old password may have made any of them.
    pub async fn set_password(&self, user: &User, password: &str) -> Result<()> {
        if let Some(p) = password_problem(password, &user.email) {
            return Err(StoreError::Other(format!("password refused: {p}")));
        }
        let pw = password.to_owned();
        let hash = self
            .limits
            .argon2
            .run(move || sec::hash_password(&pw))
            .await?
            .map_err(|e| StoreError::Other(e.to_string()))?;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE users SET password_hash = ?, password_changed_at = ?, password_breached = 0 WHERE id = ?",
        )
            .bind(hash)
            .bind(now())
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM reset_tokens WHERE user_id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(now())
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Disables or enables an account, held to [`owners_left`] as the
    /// panel's disable is: the last enabled owner of a person is not
    /// disabled. Sessions and tokens are the caller's to end.
    pub async fn set_disabled(&self, user_id: i64, disabled: bool) -> Result<()> {
        let person = self.is_persons_owner(user_id).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
            .bind(i64::from(disabled))
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if !owners_left(&mut tx, person).await? {
            return Err(StoreError::Other(
                "the last owner cannot be disabled".into(),
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_role(&self, user_id: i64, role: Role) -> Result<()> {
        let person = self.is_persons_owner(user_id).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(role.as_str())
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if !owners_left(&mut tx, person).await? {
            return Err(StoreError::Other("the last owner cannot be demoted".into()));
        }
        tx.commit().await?;
        Ok(())
    }

    /// What an administrator (`actor`, at `ip`) changes of another account,
    /// all of it with its audit entries or nothing: a stop halfway must not
    /// leave an account enabled with a role it was to have only while
    /// disabled. A new role, disabling and a reset end its sessions.
    pub async fn change_user(
        &self,
        user: &User,
        change: AccountChange,
        actor: &str,
        ip: &str,
    ) -> Result<()> {
        let person = self.is_persons_owner(user.id).await?;
        let mut tx = self.pool.begin().await?;
        if let Some(role) = change.role {
            sqlx::query("UPDATE users SET role = ? WHERE id = ?")
                .bind(role.as_str())
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            if !owners_left(&mut tx, person).await? {
                return Err(StoreError::Other("the last owner cannot be demoted".into()));
            }
        }
        if let Some(disabled) = change.disabled {
            sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
                .bind(i64::from(disabled))
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            if !owners_left(&mut tx, person).await? {
                return Err(StoreError::Other(
                    "the last owner cannot be disabled".into(),
                ));
            }
        }
        if change.reset_mfa {
            mfa_reset_in(&mut tx, user.id).await?;
        }
        if change.role.is_some() || change.disabled == Some(true) {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
        }
        let mut entries = Vec::new();
        if let Some(role) = change.role {
            entries.push((
                "user.role",
                serde_json::json!({"from": user.role, "to": role}),
            ));
        }
        if let Some(disabled) = change.disabled {
            let what = if disabled {
                "user.disabled"
            } else {
                "user.enabled"
            };
            entries.push((what, serde_json::json!({})));
        }
        if change.reset_mfa {
            entries.push(("user.mfa_reset", serde_json::json!({})));
        }
        for (what, detail) in entries {
            crate::store::audit_in(&mut tx, actor, what, &user.email, &detail, ip).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Whether `user_id` is an enabled owner account of a person (not the
    /// terminal account): changes to one are held to [`owners_left`].
    pub async fn is_persons_owner(&self, user_id: i64) -> Result<bool> {
        Ok(self.user(user_id).await?.is_some_and(|u| {
            u.role == Role::Owner && !u.disabled && !is_terminal_account(&u.email)
        }))
    }

    pub async fn delete_user(&self, user_id: i64) -> Result<()> {
        let person = self.is_persons_owner(user_id).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if !owners_left(&mut tx, person).await? {
            return Err(StoreError::Other("the last owner cannot be removed".into()));
        }
        tx.commit().await?;
        Ok(())
    }

    /// An account whose second factor was enrolled elsewhere (the
    /// installer checked a code against `secret` and showed `codes`).
    pub async fn create_enrolled_user(
        &self,
        email: &str,
        password: &str,
        role: Role,
        secret: &[u8],
        codes: &[String],
    ) -> Result<User> {
        let u = self.create_user(email, password, role).await?;
        let sealed = self.seal(TOTP_SCOPE, &u.id.to_string(), secret)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET totp_sealed = ?, totp_last_step = ? WHERE id = ?")
            .bind(sealed)
            .bind(sec::totp::step_at(now()))
            .bind(u.id)
            .execute(&mut *tx)
            .await?;
        for c in codes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(u.id)
                .bind(sec::totp::recovery_code_hash(c))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        self.user(u.id)
            .await?
            .ok_or_else(|| StoreError::Other("the new account vanished".into()))
    }

    // ---- TOTP and recovery codes ----

    /// Starts (or restarts) enrollment: a new secret waits for its first
    /// code. Returns the `otpauth://` link and the secret in base32.
    pub async fn totp_begin(&self, user: &User) -> Result<(String, String)> {
        let secret = sec::totp::new_secret().map_err(|_| rng())?;
        let sealed = self.seal(TOTP_SCOPE, &user.id.to_string(), &secret)?;
        sqlx::query("UPDATE users SET totp_pending_sealed = ?, totp_pending_at = ? WHERE id = ?")
            .bind(sealed)
            .bind(now())
            .bind(user.id)
            .execute(&self.pool)
            .await?;
        Ok((
            sec::totp::otpauth_uri("Ployrix Gateway", &user.email, &secret),
            sec::totp::base32(&secret),
        ))
    }

    /// Activates the pending secret if `code` is its current code, replacing
    /// any earlier secret, and issues new recovery codes (shown once). A
    /// pending secret older than [`TOTP_PENDING_SECS`] (or of unknown age)
    /// is no longer accepted and is removed: enrollment starts again.
    pub async fn totp_confirm(&self, user: &User, code: &str) -> Result<Option<Vec<String>>> {
        let (pending, since): (Option<String>, Option<i64>) =
            sqlx::query_as("SELECT totp_pending_sealed, totp_pending_at FROM users WHERE id = ?")
                .bind(user.id)
                .fetch_one(&self.pool)
                .await?;
        let Some(pending) = pending else {
            return Ok(None);
        };
        if since.is_none_or(|at| now() - at > TOTP_PENDING_SECS) {
            sqlx::query(
                "UPDATE users SET totp_pending_sealed = NULL, totp_pending_at = NULL WHERE id = ?",
            )
            .bind(user.id)
            .execute(&self.pool)
            .await?;
            return Ok(None);
        }
        let secret = self.open_sealed(TOTP_SCOPE, &user.id.to_string(), &pending)?;
        let Some(step) = sec::totp::verify(&secret, code, now()) else {
            return Ok(None);
        };
        let codes = new_codes()?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET totp_sealed = totp_pending_sealed, totp_pending_sealed = NULL, totp_pending_at = NULL, totp_last_step = ? WHERE id = ?")
            .bind(step)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        for c in &codes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user.id)
                .bind(sec::totp::recovery_code_hash(c))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Some(codes))
    }

    /// Whether `code` is the account's current TOTP code and was not used
    /// before (a step is accepted once: replayed codes are refused).
    pub async fn totp_check(&self, user_id: i64, code: &str) -> Result<bool> {
        let sealed: Option<String> =
            sqlx::query_scalar("SELECT totp_sealed FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        let Some(sealed) = sealed else {
            return Ok(false);
        };
        let secret = self.open_sealed(TOTP_SCOPE, &user_id.to_string(), &sealed)?;
        let Some(step) = sec::totp::verify(&secret, code, now()) else {
            return Ok(false);
        };
        let _turn = self.write_turn().await;
        let r = sqlx::query("UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)")
            .bind(step)
            .bind(user_id)
            .bind(step)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// Uses a recovery code (each works once).
    pub async fn recovery_use(&self, user_id: i64, code: &str) -> Result<bool> {
        let _turn = self.write_turn().await;
        let r = sqlx::query("UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
            .bind(now())
            .bind(user_id)
            .bind(sec::totp::recovery_code_hash(code))
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn recovery_left(&self, user_id: i64) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn recovery_regenerate(&self, user_id: i64) -> Result<Vec<String>> {
        let codes = new_codes()?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for c in &codes {
            sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)")
                .bind(user_id)
                .bind(sec::totp::recovery_code_hash(c))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(codes)
    }

    /// Removes the second factor (local recovery): the account must enroll
    /// again before it can act; its sessions, recovery codes and passkeys
    /// end, and its API tokens are revoked (whoever made the reset
    /// necessary may have made one).
    pub async fn mfa_reset(&self, user_id: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        mfa_reset_in(&mut tx, user_id).await?;
        tx.commit().await?;
        Ok(())
    }

    // ---- Sign-in throttling ----

    /// Reserves an attempt for `key` before the check it guards. One
    /// statement counts it as a failure, so parallel attempts cannot all
    /// pass a read-then-write check; from the fifth on it blocks the key
    /// for a time that doubles with every further failure (30 s … 15 min).
    /// Returns 0 when the attempt may go ahead, otherwise the seconds to
    /// wait (and the attempt is not counted). A success clears the key with
    /// [`Store::login_succeeded`]; otherwise the count is kept until the
    /// key has been quiet for [`FAILURE_MEMORY_SECS`], so waiting out one
    /// block does not start from zero again.
    pub async fn attempt(&self, key: &str) -> Result<i64> {
        self.attempt_within(key, FAILURE_MEMORY_SECS).await
    }

    /// As [`Store::attempt`] for a key that is never cleared by a success
    /// (it limits how often something is asked for): the count is forgotten
    /// after [`FAILURE_WINDOW_SECS`] without a request.
    pub async fn attempt_rate(&self, key: &str) -> Result<i64> {
        self.attempt_within(key, FAILURE_WINDOW_SECS).await
    }

    async fn attempt_within(&self, key: &str, memory: i64) -> Result<i64> {
        // Before the clock is read: the wait must not shorten a block.
        let turn = self.write_turn().await;
        let t = now();
        // SET expressions see the old row, so the new count (the CASE) is
        // spelled out where the block needs it.
        const SQL: &str = "INSERT INTO login_throttle (key, failures, last_at, blocked_until) VALUES (?1, 1, ?2, 0)
             ON CONFLICT(key) DO UPDATE SET
               failures = (CASE WHEN ?2 - last_at >= ?3 THEN 1 ELSE failures + 1 END),
               last_at = ?2,
               blocked_until = CASE WHEN (CASE WHEN ?2 - last_at >= ?3 THEN 1 ELSE failures + 1 END) >= ?4
                 THEN ?2 + MIN(30 << MIN((CASE WHEN ?2 - last_at >= ?3 THEN 1 ELSE failures + 1 END) - ?4, 5), ?5) ELSE 0 END
             WHERE blocked_until <= ?2
             RETURNING failures";
        let counted: Option<i64> = sqlx::query_scalar(SQL)
            .bind(key)
            .bind(t)
            .bind(memory)
            .bind(MAX_FAILURES)
            .bind(MAX_BLOCK_SECS)
            .fetch_optional(&self.pool)
            .await?;
        drop(turn);
        if counted.is_some() {
            return Ok(0);
        }
        let until: Option<i64> =
            sqlx::query_scalar("SELECT blocked_until FROM login_throttle WHERE key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?;
        Ok(until.map_or(1, |u| (u - t).max(1)))
    }

    /// Counts an attempt on `key` without ever blocking it, and returns the
    /// count so far (this one included). Same memory as [`Store::attempt`];
    /// a success clears it with [`Store::login_succeeded`].
    pub async fn attempt_count(&self, key: &str) -> Result<i64> {
        let _turn = self.write_turn().await;
        let t = now();
        Ok(sqlx::query_scalar(
            "INSERT INTO login_throttle (key, failures, last_at, blocked_until) VALUES (?1, 1, ?2, 0)
             ON CONFLICT(key) DO UPDATE SET
               failures = (CASE WHEN ?2 - last_at >= ?3 THEN 1 ELSE failures + 1 END),
               last_at = ?2
             RETURNING failures",
        )
        .bind(key)
        .bind(t)
        .bind(FAILURE_MEMORY_SECS)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn login_succeeded(&self, key: &str) -> Result<()> {
        let _turn = self.write_turn().await;
        sqlx::query("DELETE FROM login_throttle WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- Sessions ----

    /// A new session; returns the cookie value (only its hash is kept).
    pub async fn session_create(
        &self,
        user_id: i64,
        mfa_passed: bool,
        ip: &str,
        ua: &str,
    ) -> Result<(String, String)> {
        let token = sec::random_token().map_err(|_| rng())?;
        let csrf = sec::random_token().map_err(|_| rng())?;
        let _turn = self.write_turn().await;
        let t = now();
        let life = if mfa_passed {
            ABSOLUTE_SECS
        } else {
            MFA_PENDING_SECS
        };
        sqlx::query("INSERT INTO sessions (id_hash, user_id, csrf, mfa_passed, created_at, last_seen, expires_at, reauth_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(sec::token_hash(&token))
            .bind(user_id)
            .bind(&csrf)
            .bind(i64::from(mfa_passed))
            .bind(t)
            .bind(t)
            .bind(t + life)
            .bind(t)
            .bind(truncate(ip, 64))
            .bind(truncate(ua, 256))
            .execute(&self.pool)
            .await?;
        Ok((token, csrf))
    }

    /// The live session of a cookie value; touches `last_seen` (at most
    /// once a minute) and ends sessions idle or past their end.
    pub async fn session(&self, token: &str) -> Result<Option<Session>> {
        let id_hash = sec::token_hash(token);
        let Some(r) = sqlx::query("SELECT s.*, u.disabled FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?")
            .bind(&id_hash)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        let t = now();
        let s = Session {
            id_hash: id_hash.clone(),
            user_id: r.try_get("user_id")?,
            csrf: r.try_get("csrf")?,
            mfa_passed: r.try_get::<i64, _>("mfa_passed")? != 0,
            created_at: r.try_get("created_at")?,
            last_seen: r.try_get("last_seen")?,
            expires_at: r.try_get("expires_at")?,
            reauth_at: r.try_get("reauth_at")?,
            ip: r.try_get("ip")?,
            user_agent: r.try_get("user_agent")?,
        };
        let disabled = r.try_get::<i64, _>("disabled")? != 0;
        if disabled || t >= s.expires_at || t - s.last_seen > IDLE_SECS {
            let _turn = self.write_turn().await;
            sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
                .bind(&id_hash)
                .execute(&self.pool)
                .await?;
            return Ok(None);
        }
        if t - s.last_seen >= 60 {
            let _turn = self.write_turn().await;
            sqlx::query("UPDATE sessions SET last_seen = ? WHERE id_hash = ?")
                .bind(t)
                .bind(&id_hash)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(s))
    }

    /// The account of a full session (second factor given) that is still
    /// live, by its id hash. Read only: unlike [`Self::session`] it does
    /// not touch `last_seen`, so a long-lived stream that re-checks its
    /// session does not keep an idle session alive.
    pub async fn session_live(&self, id_hash: &str) -> Result<Option<i64>> {
        let Some(r) = sqlx::query("SELECT s.user_id, s.mfa_passed, s.expires_at, s.last_seen, u.disabled FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?")
            .bind(id_hash)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        let t = now();
        let live = r.try_get::<i64, _>("mfa_passed")? != 0
            && r.try_get::<i64, _>("disabled")? == 0
            && t < r.try_get::<i64, _>("expires_at")?
            && t - r.try_get::<i64, _>("last_seen")? <= IDLE_SECS;
        Ok(if live {
            Some(r.try_get("user_id")?)
        } else {
            None
        })
    }

    pub async fn session_reauthenticated(&self, id_hash: &str) -> Result<()> {
        sqlx::query("UPDATE sessions SET reauth_at = ? WHERE id_hash = ?")
            .bind(now())
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn session_delete(&self, id_hash: &str) -> Result<()> {
        let _turn = self.write_turn().await;
        sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn sessions_of(&self, user_id: i64) -> Result<Vec<Session>> {
        let rows = sqlx::query("SELECT * FROM sessions WHERE user_id = ? ORDER BY last_seen DESC")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(Session {
                    id_hash: r.try_get("id_hash")?,
                    user_id: r.try_get("user_id")?,
                    csrf: String::new(),
                    mfa_passed: r.try_get::<i64, _>("mfa_passed")? != 0,
                    created_at: r.try_get("created_at")?,
                    last_seen: r.try_get("last_seen")?,
                    expires_at: r.try_get("expires_at")?,
                    reauth_at: r.try_get("reauth_at")?,
                    ip: r.try_get("ip")?,
                    user_agent: r.try_get("user_agent")?,
                })
            })
            .collect()
    }

    /// Ends every session of the account, but `keep` (the caller's own).
    pub async fn sessions_revoke(&self, user_id: i64, keep: Option<&str>) -> Result<u64> {
        let r = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?")
            .bind(user_id)
            .bind(keep.unwrap_or(""))
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected())
    }

    // ---- Password-reset tokens ----

    /// A new reset token (earlier ones of the account stop working).
    pub async fn reset_create(&self, user_id: i64) -> Result<String> {
        let token = sec::random_token().map_err(|_| rng())?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM reset_tokens WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
            .bind(sec::token_hash(&token))
            .bind(user_id)
            .bind(now() + RESET_SECS)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(token)
    }

    /// A reset token for a request anyone can make for the account
    /// (`forgot`): `None` while the account still has a link that works. So
    /// asking again and again neither voids the link the account's holder
    /// is about to open nor mails them more than one per
    /// [`RESET_SECS`]; a link that was used or ran out makes room for a new
    /// one.
    pub async fn reset_request(&self, user_id: i64) -> Result<Option<String>> {
        let token = sec::random_token().map_err(|_| rng())?;
        let t = now();
        // One link however many ask at once: the store is SQLite, which
        // has one writer at a time, and this transaction's first statement
        // is a write, so it takes the write lock before it reads anything
        // (it waits for another request's transaction to end, up to the
        // busy timeout, and then sees that one's row). The statement order
        // matters: a read placed before the DELETE would let two requests
        // both find no link.
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM reset_tokens WHERE user_id = ? AND (used_at IS NOT NULL OR expires_at <= ?)",
        )
        .bind(user_id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        let made = sqlx::query(
            "INSERT INTO reset_tokens (token_hash, user_id, expires_at)
             SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM reset_tokens WHERE user_id = ?2)",
        )
        .bind(sec::token_hash(&token))
        .bind(user_id)
        .bind(t + RESET_SECS)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((made.rows_affected() == 1).then_some(token))
    }

    /// Removes the account's unused reset link (its mail could not be
    /// sent).
    pub async fn reset_withdraw(&self, user_id: i64) -> Result<()> {
        sqlx::query("DELETE FROM reset_tokens WHERE user_id = ? AND used_at IS NULL")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Removes every unused password-reset link of every account (a link
    /// sent before is a way in); answers how many.
    pub async fn reset_withdraw_all(&self) -> Result<u64> {
        let r = sqlx::query("DELETE FROM reset_tokens WHERE used_at IS NULL")
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected())
    }

    /// The account of a live reset token, using it up.
    pub async fn reset_consume(&self, token: &str) -> Result<Option<User>> {
        let id: Option<i64> = sqlx::query_scalar(
            "UPDATE reset_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING user_id",
        )
        .bind(now())
        .bind(sec::token_hash(token))
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        match id {
            Some(id) => self.user(id).await,
            None => Ok(None),
        }
    }

    // ---- API tokens ----

    /// A new token with `scopes` (each must be allowed by the owner's
    /// role); returns the token (shown once) and its id.
    pub async fn api_token_create(
        &self,
        user: &User,
        name: &str,
        scopes: &[Permission],
        expires_at: Option<i64>,
    ) -> Result<(String, i64)> {
        if name.trim().is_empty() || name.len() > 100 {
            return Err(StoreError::Other(
                "a token needs a name of at most 100 characters".into(),
            ));
        }
        if scopes.is_empty() {
            return Err(StoreError::Other(
                "a token needs at least one permission".into(),
            ));
        }
        if let Some(p) = scopes.iter().find(|p| !user.role.allows(**p)) {
            return Err(StoreError::Other(format!("your role cannot grant {p:?}")));
        }
        if expires_at.is_some_and(|e| e <= now()) {
            return Err(StoreError::Other("the expiry is in the past".into()));
        }
        let token = format!("pgw_{}", sec::random_token().map_err(|_| rng())?);
        let id: i64 = sqlx::query_scalar("INSERT INTO api_tokens (user_id, name, token_hash, scopes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id")
            .bind(user.id)
            .bind(name.trim())
            .bind(sec::token_hash(&token))
            .bind(serde_json::to_string(scopes).map_err(|e| StoreError::Other(e.to_string()))?)
            .bind(now())
            .bind(expires_at)
            .fetch_one(&self.pool)
            .await?;
        Ok((token, id))
    }

    /// The account and permissions of a live token: its scopes, narrowed
    /// to what the owner's role allows today.
    pub async fn api_token(&self, token: &str) -> Result<Option<(User, Vec<Permission>)>> {
        let Some(r) = sqlx::query("SELECT id, user_id, scopes, expires_at FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL")
            .bind(sec::token_hash(token))
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        if r.try_get::<Option<i64>, _>("expires_at")?
            .is_some_and(|e| e <= now())
        {
            return Ok(None);
        }
        let Some(user) = self.user(r.try_get("user_id")?).await? else {
            return Ok(None);
        };
        if user.disabled || !user.mfa_enabled {
            return Ok(None);
        }
        // Names no longer known (a permission that was removed) grant
        // nothing.
        let names: Vec<String> = serde_json::from_str(&r.try_get::<String, _>("scopes")?)
            .map_err(|e| StoreError::Other(e.to_string()))?;
        let scopes = names
            .into_iter()
            .filter_map(|n| serde_json::from_value::<Permission>(serde_json::Value::String(n)).ok())
            .filter(|p| user.role.allows(*p))
            .collect();
        sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
            .bind(now())
            .bind(r.try_get::<i64, _>("id")?)
            .execute(&self.pool)
            .await?;
        Ok(Some((user, scopes)))
    }

    pub async fn api_tokens_of(&self, user_id: Option<i64>) -> Result<Vec<serde_json::Value>> {
        let rows = sqlx::query("SELECT t.id, t.name, t.scopes, t.created_at, t.expires_at, t.last_used_at, t.revoked_at, u.email FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE (? IS NULL OR t.user_id = ?) ORDER BY t.id DESC")
            .bind(user_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(serde_json::json!({
                    "id": r.try_get::<i64, _>("id")?,
                    "name": r.try_get::<String, _>("name")?,
                    "owner": r.try_get::<String, _>("email")?,
                    "scopes": serde_json::from_str::<serde_json::Value>(&r.try_get::<String, _>("scopes")?).unwrap_or_default(),
                    "created_at": r.try_get::<i64, _>("created_at")?,
                    "expires_at": r.try_get::<Option<i64>, _>("expires_at")?,
                    "last_used_at": r.try_get::<Option<i64>, _>("last_used_at")?,
                    "revoked_at": r.try_get::<Option<i64>, _>("revoked_at")?,
                }))
            })
            .collect()
    }

    /// The account a token belongs to.
    pub async fn api_token_owner(&self, id: i64) -> Result<Option<User>> {
        let uid: Option<i64> = sqlx::query_scalar("SELECT user_id FROM api_tokens WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        match uid {
            Some(uid) => self.user(uid).await,
            None => Ok(None),
        }
    }

    // ---- Pruning ----

    /// Removes what is no longer needed: ended sessions, used or expired
    /// reset links, throttle rows past their memory and block, and audit
    /// entries older than [`AUDIT_KEEP_SECS`].
    pub async fn prune(&self, t: i64) -> Result<Pruned> {
        let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at <= ? OR last_seen < ?")
            .bind(t)
            .bind(t - IDLE_SECS)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let reset_tokens =
            sqlx::query("DELETE FROM reset_tokens WHERE used_at IS NOT NULL OR expires_at <= ?")
                .bind(t)
                .execute(&self.pool)
                .await?
                .rows_affected();
        let throttle =
            sqlx::query("DELETE FROM login_throttle WHERE blocked_until <= ? AND last_at <= ?")
                .bind(t)
                .bind(t - FAILURE_MEMORY_SECS)
                .execute(&self.pool)
                .await?
                .rows_affected();
        let audit = sqlx::query("DELETE FROM audit WHERE at < ?")
            .bind(t - AUDIT_KEEP_SECS)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(Pruned {
            sessions,
            reset_tokens,
            throttle,
            audit,
        })
    }

    /// Revokes every live API token of the account; returns how many.
    pub async fn api_tokens_revoke(&self, user_id: i64) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        )
        .bind(now())
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    /// Ends every session, revokes every live API token, withdraws every
    /// unused password-reset link and every node enrollment invite, in one
    /// transaction: all of it happens or none of it (an installer reusing
    /// kept data can then say which). Answers how many of each.
    pub async fn revoke_every_way_in(&self) -> Result<Revoked> {
        let mut tx = self.pool.begin().await?;
        let sessions = sqlx::query("DELETE FROM sessions")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let tokens = sqlx::query("UPDATE api_tokens SET revoked_at = ? WHERE revoked_at IS NULL")
            .bind(now())
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let resets = sqlx::query("DELETE FROM reset_tokens WHERE used_at IS NULL")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let invites = sqlx::query("DELETE FROM node_invites")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(Revoked {
            sessions,
            tokens,
            resets,
            invites,
        })
    }

    /// Revokes a token; `owner`: only if it belongs to that account.
    pub async fn api_token_revoke(&self, id: i64, owner: Option<i64>) -> Result<bool> {
        let r = sqlx::query("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND (? IS NULL OR user_id = ?)")
            .bind(now())
            .bind(id)
            .bind(owner)
            .bind(owner)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }
}

/// What one [`Store::prune`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pruned {
    pub sessions: u64,
    pub reset_tokens: u64,
    pub throttle: u64,
    pub audit: u64,
}

/// Prunes once an hour while the panel runs (spawned by `serve`).
pub async fn prune_schedule(store: &Store) {
    loop {
        match store.prune(now()).await {
            Ok(p) if p != Pruned::default() => tracing::info!(
                sessions = p.sessions,
                reset_tokens = p.reset_tokens,
                throttle = p.throttle,
                audit = p.audit,
                "pruned"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "pruning failed"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

fn new_codes() -> Result<Vec<String>> {
    (0..RECOVERY_CODES)
        .map(|_| sec::totp::recovery_code().map_err(|_| rng()))
        .collect()
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// A signed-in (or half signed-in) browser.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Session {
    /// The SHA-256 of the cookie value: an id that cannot be replayed.
    pub id_hash: String,
    pub user_id: i64,
    #[serde(skip)]
    pub csrf: String,
    pub mfa_passed: bool,
    pub created_at: i64,
    pub last_seen: i64,
    pub expires_at: i64,
    pub reauth_at: i64,
    pub ip: String,
    pub user_agent: String,
}

/// What [`Store::change_user`] changes; `None` leaves it as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AccountChange {
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub reset_mfa: bool,
}

/// What [`Store::revoke_every_way_in`] ended.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    pub sessions: u64,
    pub tokens: u64,
    pub resets: u64,
    pub invites: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A role given together with "disabled" never stands without it.
    #[tokio::test]
    async fn changing_an_account_is_all_or_nothing() {
        let s = store("change-user").await;
        s.create_user("o@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("owner");
        let u = s
            .create_user("a@example.com", "a long enough password 1", Role::Viewer)
            .await
            .expect("user");
        s.session_create(u.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        let rename = |from: &'static str, to: &'static str| {
            let q = format!("ALTER TABLE {from} RENAME TO {to}");
            let pool = s.pool.clone();
            async move {
                sqlx::query(sqlx::AssertSqlSafe(q))
                    .execute(&pool)
                    .await
                    .expect("rename");
            }
        };
        let raise = AccountChange {
            role: Some(Role::Administrator),
            disabled: Some(true),
            reset_mfa: false,
        };
        let entries = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT action FROM audit WHERE target = 'a@example.com' ORDER BY id",
            )
            .fetch_all(&s.pool)
            .await
            .expect("audit")
        };
        // The last part fails: its table is gone.
        rename("audit", "gone").await;
        s.change_user(&u, raise, "o@example.com", "198.51.100.7")
            .await
            .expect_err("fails half-way");
        rename("gone", "audit").await;
        let now = s.user(u.id).await.expect("q").expect("user");
        assert_eq!((now.role, now.disabled), (Role::Viewer, false));
        assert_eq!(s.sessions_of(u.id).await.expect("q").len(), 1, "kept");
        assert!(entries().await.is_empty());
        s.change_user(&u, raise, "o@example.com", "198.51.100.7")
            .await
            .expect("changed");
        let now = s.user(u.id).await.expect("q").expect("user");
        assert_eq!((now.role, now.disabled), (Role::Administrator, true));
        assert!(s.sessions_of(u.id).await.expect("q").is_empty());
        assert_eq!(entries().await, ["user.role", "user.disabled"]);
        // Enabling alone ends no session.
        s.session_create(u.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        let enable = AccountChange {
            disabled: Some(false),
            ..AccountChange::default()
        };
        s.change_user(&u, enable, "o@example.com", "198.51.100.7")
            .await
            .expect("enabled");
        assert_eq!(s.sessions_of(u.id).await.expect("q").len(), 1);
    }

    /// Revoking every way in is one transaction: when a part fails, nothing
    /// was revoked, so a caller can say so.
    #[tokio::test]
    async fn revoking_every_way_in_is_all_or_nothing() {
        let s = store("revoke-all").await;
        let u = s
            .create_user("a@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.session_create(u.id, true, "198.51.100.7", "test")
            .await
            .expect("session");
        s.reset_create(u.id).await.expect("reset");
        // The last part fails: its table is gone.
        sqlx::query("ALTER TABLE node_invites RENAME TO node_invites_gone")
            .execute(&s.pool)
            .await
            .expect("rename");
        s.revoke_every_way_in().await.expect_err("fails half-way");
        assert_eq!(s.sessions_of(u.id).await.expect("q").len(), 1, "kept");
        sqlx::query("ALTER TABLE node_invites_gone RENAME TO node_invites")
            .execute(&s.pool)
            .await
            .expect("rename");
        let r = s.revoke_every_way_in().await.expect("revoked");
        assert_eq!((r.sessions, r.resets, r.invites), (1, 1, 0));
        assert!(s.sessions_of(u.id).await.expect("q").is_empty());
    }

    /// The terminal account (root's socket, in panel mode too) is no
    /// owner a person signs in with: the last person's owner cannot be
    /// demoted or removed because it is there.
    #[tokio::test]
    async fn the_last_persons_owner_stays_next_to_the_terminal_account() {
        let s = store("last-owner").await;
        let a = s
            .create_user("a@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        s.ensure_terminal_account().await.expect("terminal");
        let e = s.set_role(a.id, Role::Viewer).await.expect_err("demote");
        assert!(e.to_string().contains("last owner"), "{e}");
        let e = s.delete_user(a.id).await.expect_err("delete");
        assert!(e.to_string().contains("last owner"), "{e}");
        assert_eq!(
            s.user(a.id).await.expect("q").expect("kept").role,
            Role::Owner
        );
        // With a second person's owner, one of them may go.
        let b = s
            .create_user("b@example.com", "a long enough password 2", Role::Owner)
            .await
            .expect("user");
        s.set_role(a.id, Role::Viewer).await.expect("demoted");
        s.set_role(b.id, Role::Viewer)
            .await
            .expect_err("now the last");
        s.delete_user(a.id).await.expect("removed");
        // Changes to others stay possible with no person's owner involved.
        let c = s
            .create_user("c@example.com", "a long enough password 3", Role::Viewer)
            .await
            .expect("user");
        s.set_role(c.id, Role::Operator)
            .await
            .expect("not an owner");
        s.delete_user(c.id).await.expect("not an owner");
    }

    async fn store(tag: &str) -> Store {
        let d = std::env::temp_dir().join(format!(
            "pgw-accounts-{tag}-{}-{}",
            std::process::id(),
            &sec::random_token().expect("rng")[..8]
        ));
        Store::open(&d).await.expect("store")
    }

    /// However many ask at once, an account has one reset link that
    /// works: one caller gets the token, and one row is stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_reset_requests_make_one_link() {
        let s = std::sync::Arc::new(store("resets").await);
        let u = s
            .create_user("a@example.com", "a long enough password 1", Role::Owner)
            .await
            .expect("user");
        for round in 0..5 {
            let mut tasks = Vec::new();
            for _ in 0..40 {
                let s = s.clone();
                tasks.push(tokio::spawn(async move { s.reset_request(u.id).await }));
            }
            let mut links = Vec::new();
            for t in tasks {
                if let Some(token) = t.await.expect("task").expect("request") {
                    links.push(token);
                }
            }
            assert_eq!(links.len(), 1, "round {round}: {} links", links.len());
            let rows: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM reset_tokens WHERE user_id = ?")
                    .bind(u.id)
                    .fetch_one(&s.pool)
                    .await
                    .expect("count");
            assert_eq!(rows, 1, "round {round}");
            // The link works once and makes room for the next.
            assert!(s.reset_consume(&links[0]).await.expect("use").is_some());
            assert!(s.reset_consume(&links[0]).await.expect("use").is_none());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fifty_parallel_attempts_reserve_only_the_limit() {
        let s = std::sync::Arc::new(store("attempts").await);
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let s = s.clone();
            tasks.push(tokio::spawn(async move { s.attempt("user:x").await }));
        }
        let mut allowed = 0;
        for t in tasks {
            if t.await.expect("task").expect("attempt") == 0 {
                allowed += 1;
            }
        }
        assert_eq!(allowed, MAX_FAILURES, "only the limit gets through");
        let (failures, until): (i64, i64) = sqlx::query_as(
            "SELECT failures, blocked_until FROM login_throttle WHERE key = 'user:x'",
        )
        .fetch_one(&s.pool)
        .await
        .expect("row");
        assert_eq!(failures, MAX_FAILURES, "every attempt that ran is counted");
        assert!(until > now());
        assert!(
            s.attempt("user:x").await.expect("attempt") > 0,
            "still blocked"
        );
        s.login_succeeded("user:x").await.expect("clear");
        assert_eq!(s.attempt("user:x").await.expect("attempt"), 0);
    }

    /// Moves a throttle row into the past: its block (if any) is over and
    /// its last counted attempt was `ago` seconds ago.
    async fn age(s: &Store, key: &str, ago: i64) {
        sqlx::query("UPDATE login_throttle SET last_at = ?, blocked_until = MIN(blocked_until, ?) WHERE key = ?")
            .bind(now() - ago)
            .bind(now() - 1)
            .bind(key)
            .execute(&s.pool)
            .await
            .expect("age");
    }

    /// Waiting out a block does not start the count again: the waits keep
    /// growing to the longest one, and only a long quiet time or a success
    /// forgets them.
    #[tokio::test]
    async fn failures_are_remembered_across_blocks_until_a_long_quiet_time() {
        let s = store("memory").await;
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(s.attempt("mfa:1").await.expect("attempt"), 0);
        }
        // Every further attempt is let through once its block is over (and
        // well past the old 15 minute window), and earns a longer block.
        let mut waits = Vec::new();
        for _ in 0..8 {
            age(&s, "mfa:1", FAILURE_WINDOW_SECS + MAX_BLOCK_SECS + 60).await;
            assert_eq!(s.attempt("mfa:1").await.expect("attempt"), 0);
            waits.push(s.attempt("mfa:1").await.expect("blocked"));
        }
        let near = |got: i64, want: i64| (want - 2..=want).contains(&got);
        for (got, want) in waits.iter().zip([30, 60, 120, 240, 480, 900, 900, 900]) {
            assert!(near(*got, want), "{waits:?}");
        }
        // A day of tries, each made the moment its block ends: the first
        // four are free, then the waits above, then one per longest block.
        let ramp: i64 = [30, 60, 120, 240, 480].iter().sum();
        let per_day = MAX_FAILURES - 1 + 5 + (86_400 - ramp) / MAX_BLOCK_SECS + 1;
        assert!(per_day <= 105, "{per_day} tries a day");
        // Quiet for less than the memory: still the longest block.
        age(&s, "mfa:1", FAILURE_MEMORY_SECS - 60).await;
        assert_eq!(s.attempt("mfa:1").await.expect("attempt"), 0);
        assert!(near(s.attempt("mfa:1").await.expect("blocked"), 900));
        // Quiet for the whole memory: from one again.
        age(&s, "mfa:1", FAILURE_MEMORY_SECS).await;
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(s.attempt("mfa:1").await.expect("attempt"), 0);
        }
        assert_eq!(s.attempt("mfa:1").await.expect("fifth"), 0);
        assert!(s.attempt("mfa:1").await.expect("blocked") > 0);
        // A success forgets at once.
        s.login_succeeded("mfa:1").await.expect("clear");
        assert_eq!(s.attempt("mfa:1").await.expect("attempt"), 0);

        // A key that only limits a rate forgets after the short window.
        for _ in 0..MAX_FAILURES {
            assert_eq!(s.attempt_rate("forgot:a").await.expect("attempt"), 0);
        }
        assert!(s.attempt_rate("forgot:a").await.expect("blocked") > 0);
        age(&s, "forgot:a", FAILURE_WINDOW_SECS).await;
        for _ in 0..MAX_FAILURES {
            assert_eq!(s.attempt_rate("forgot:a").await.expect("attempt"), 0);
        }

        // Counting without blocking: for the account-wide slow-down.
        for n in 1..=ACCOUNT_SLOW_AFTER + 5 {
            assert_eq!(s.attempt_count("user:a").await.expect("count"), n);
        }
        assert_eq!(account_delay_secs(ACCOUNT_SLOW_AFTER), 0);
        assert_eq!(account_delay_secs(ACCOUNT_SLOW_AFTER + 1), 1);
        assert_eq!(account_delay_secs(ACCOUNT_SLOW_AFTER + 20), 2);
        assert_eq!(account_delay_secs(10_000), ACCOUNT_SLOW_MAX_SECS);
        assert_eq!(account_delay_secs(i64::MAX), ACCOUNT_SLOW_MAX_SECS);
    }

    /// Removing the second factor, and the local command that ends an
    /// account's tokens, leave no API token of that account alive; other
    /// accounts keep theirs.
    #[tokio::test]
    async fn a_second_factor_reset_revokes_the_accounts_api_tokens() {
        let s = store("mfa-reset-tokens").await;
        let pw = "correct horse battery staple";
        let a = s
            .create_user("a@example.com", pw, Role::Operator)
            .await
            .expect("a");
        let b = s
            .create_user("b@example.com", pw, Role::Operator)
            .await
            .expect("b");
        let mint = async |u: &User| {
            s.api_token_create(u, "ci", &[Permission::Read], None)
                .await
                .expect("token");
        };
        // A token does nothing while its account has no second factor;
        // what counts is that it stays dead once the account has one
        // again, so the stored state is read.
        let live = async |u: &User| -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL",
            )
            .bind(u.id)
            .fetch_one(&s.pool)
            .await
            .expect("count")
        };
        mint(&a).await;
        mint(&a).await;
        mint(&b).await;
        s.mfa_reset(a.id).await.expect("reset");
        assert_eq!((live(&a).await, live(&b).await), (0, 1));

        mint(&a).await;
        assert_eq!(s.api_tokens_revoke(a.id).await.expect("revoke"), 1);
        assert_eq!((live(&a).await, live(&b).await), (0, 1));
        assert_eq!(s.api_tokens_revoke(a.id).await.expect("revoke"), 0);
    }

    /// An account at the reserved address that someone enrolled an
    /// authenticator for: once it is the terminal account, neither that
    /// authenticator, nor its recovery codes, nor an enrolment that was
    /// under way is worth anything.
    #[tokio::test]
    async fn an_adopted_terminal_account_loses_its_authenticator_and_recovery_codes() {
        let s = store("adopt-mfa").await;
        let u = s
            .create_user(
                "earlier@example.com",
                "a long enough pass phrase",
                Role::Viewer,
            )
            .await
            .expect("user");
        let column = async |sql: &'static str| -> Option<String> {
            sqlx::query_scalar(sql)
                .bind(u.id)
                .fetch_one(&s.pool)
                .await
                .expect("column")
        };
        let secret_of = |sealed: &str| {
            s.open_sealed(TOTP_SCOPE, &u.id.to_string(), sealed)
                .expect("open")
        };
        s.totp_begin(&u).await.expect("begin");
        let pending = column("SELECT totp_pending_sealed FROM users WHERE id = ?")
            .await
            .expect("pending");
        let code = format!(
            "{:06}",
            sec::totp::code_at(&secret_of(&pending), sec::totp::step_at(now()))
        );
        let codes = s
            .totp_confirm(&u, &code)
            .await
            .expect("confirm")
            .expect("enrolled");
        let old = secret_of(
            &column("SELECT totp_sealed FROM users WHERE id = ?")
                .await
                .expect("enrolled"),
        );
        // A second enrolment, begun and left open.
        s.totp_begin(&u).await.expect("begin again");
        sqlx::query("UPDATE users SET email = ? WHERE id = ?")
            .bind(TERMINAL_ACCOUNT)
            .bind(u.id)
            .execute(&s.pool)
            .await
            .expect("rename");
        assert_eq!(
            s.recovery_left(u.id).await.expect("left"),
            codes.len() as i64
        );

        let t = s.ensure_terminal_account().await.expect("ensure");
        assert_eq!(t.id, u.id);
        assert!(t.mfa_enabled, "the account has a second factor");
        let new = secret_of(
            &column("SELECT totp_sealed FROM users WHERE id = ?")
                .await
                .expect("a factor"),
        );
        assert_ne!(old, new, "the authenticator someone held still works");
        assert_eq!(
            column("SELECT totp_pending_sealed FROM users WHERE id = ?").await,
            None
        );
        assert_eq!(s.recovery_left(u.id).await.expect("left"), 0);
        assert!(!s.recovery_use(u.id, &codes[0]).await.expect("use"));
    }

    /// A new authenticator secret can be confirmed for a few minutes only;
    /// an abandoned one is refused even with its right code, and removed.
    #[tokio::test]
    async fn a_pending_authenticator_secret_expires() {
        let s = store("pending").await;
        let u = s
            .create_user("p@example.com", "a long enough pass phrase", Role::Viewer)
            .await
            .expect("user");
        let code = |s: &Store| {
            let pool = s.pool.clone();
            let id = u.id;
            async move {
                let sealed: Option<String> =
                    sqlx::query_scalar("SELECT totp_pending_sealed FROM users WHERE id = ?")
                        .bind(id)
                        .fetch_one(&pool)
                        .await
                        .expect("pending");
                sealed
            }
        };
        let right = |s: &Store, sealed: &str| {
            let secret = s
                .open_sealed(TOTP_SCOPE, &u.id.to_string(), sealed)
                .expect("open");
            format!(
                "{:06}",
                sec::totp::code_at(&secret, sec::totp::step_at(now()))
            )
        };
        s.totp_begin(&u).await.expect("begin");
        let sealed = code(&s).await.expect("a secret waits");
        sqlx::query("UPDATE users SET totp_pending_at = ? WHERE id = ?")
            .bind(now() - TOTP_PENDING_SECS - 1)
            .bind(u.id)
            .execute(&s.pool)
            .await
            .expect("age");
        assert!(
            s.totp_confirm(&u, &right(&s, &sealed))
                .await
                .expect("confirm")
                .is_none(),
            "an old pending secret was accepted"
        );
        assert!(code(&s).await.is_none(), "and it is gone");
        // One of unknown age (from before its time was recorded) too.
        s.totp_begin(&u).await.expect("begin");
        let sealed = code(&s).await.expect("a secret waits");
        sqlx::query("UPDATE users SET totp_pending_at = NULL WHERE id = ?")
            .bind(u.id)
            .execute(&s.pool)
            .await
            .expect("no time");
        assert!(
            s.totp_confirm(&u, &right(&s, &sealed))
                .await
                .expect("confirm")
                .is_none()
        );
        // A fresh one is accepted.
        s.totp_begin(&u).await.expect("begin");
        let sealed = code(&s).await.expect("a secret waits");
        assert!(
            s.totp_confirm(&u, &right(&s, &sealed))
                .await
                .expect("confirm")
                .is_some()
        );
    }

    #[tokio::test]
    async fn prune_removes_what_has_ended_and_keeps_the_rest() {
        let s = store("prune").await;
        let t = now();
        let uid: i64 = sqlx::query_scalar("INSERT INTO users (email, password_hash, role, created_at, password_changed_at) VALUES ('p@example.com', 'x', 'viewer', ?, ?) RETURNING id")
            .bind(t)
            .bind(t)
            .fetch_one(&s.pool)
            .await
            .expect("user");
        // Sessions: expired, idle too long, live.
        for (id, last_seen, expires) in [
            ("expired", t - 10, t - 1),
            ("idle", t - IDLE_SECS - 5, t + 3600),
            ("live", t, t + 3600),
        ] {
            sqlx::query("INSERT INTO sessions (id_hash, user_id, csrf, mfa_passed, created_at, last_seen, expires_at, reauth_at, ip, user_agent) VALUES (?, ?, '', 1, ?, ?, ?, ?, '', '')")
                .bind(id).bind(uid).bind(t - 100).bind(last_seen).bind(expires).bind(t - 100)
                .execute(&s.pool).await.expect("session");
        }
        // Reset links: used, expired, live.
        for (h, exp, used) in [
            ("used", t + 600, Some(t)),
            ("old", t - 1, None),
            ("fresh", t + 600, None),
        ] {
            sqlx::query("INSERT INTO reset_tokens (token_hash, user_id, expires_at, used_at) VALUES (?, ?, ?, ?)")
                .bind(h).bind(uid).bind(exp).bind(used)
                .execute(&s.pool).await.expect("reset");
        }
        // Throttle rows: quiet past the memory, still blocked, remembered.
        for (k, first, until) in [
            ("stale", t - FAILURE_MEMORY_SECS - 1, 0),
            ("blocked", t - FAILURE_MEMORY_SECS - 1, t + 60),
            ("recent", t - FAILURE_WINDOW_SECS - 10, 0),
        ] {
            sqlx::query("INSERT INTO login_throttle (key, failures, last_at, blocked_until) VALUES (?, 3, ?, ?)")
                .bind(k).bind(first).bind(until)
                .execute(&s.pool).await.expect("throttle");
        }
        // Audit: older than 400 days, and recent.
        for at in [t - AUDIT_KEEP_SECS - 86_400, t - 86_400] {
            sqlx::query("INSERT INTO audit (at, actor, action) VALUES (?, 'a', 'x')")
                .bind(at)
                .execute(&s.pool)
                .await
                .expect("audit");
        }
        let p = s.prune(t).await.expect("prune");
        assert_eq!(
            p,
            Pruned {
                sessions: 2,
                reset_tokens: 2,
                throttle: 1,
                audit: 1
            }
        );
        let left = |q: &'static str| {
            let pool = s.pool.clone();
            async move {
                sqlx::query_scalar::<_, String>(q)
                    .fetch_all(&pool)
                    .await
                    .expect("q")
            }
        };
        assert_eq!(left("SELECT id_hash FROM sessions").await, ["live"]);
        assert_eq!(left("SELECT token_hash FROM reset_tokens").await, ["fresh"]);
        let mut keys = left("SELECT key FROM login_throttle").await;
        keys.sort();
        assert_eq!(keys, ["blocked", "recent"]);
        // Recent audit entries stay append-only.
        assert!(
            sqlx::query("DELETE FROM audit")
                .execute(&s.pool)
                .await
                .is_err()
        );
        assert_eq!(s.prune(t).await.expect("again"), Pruned::default());
    }

    #[test]
    fn weak_passwords_are_refused_and_passphrases_accepted() {
        let e = "operator@example.com";
        for bad in [
            "short",
            "aaaaaaaaaaaaaaaa",
            "password1234",
            "Password123456",
            "qwerty123456",
            "abcdefghijklmn",
            "12345678901234",
            "my name is operator!",
        ] {
            assert!(password_problem(bad, e).is_some(), "{bad}");
        }
        for good in [
            "correct horse battery staple",
            "Tr0ub4dor&3-lantern-quiet",
            "ein Passwort mit Umlauten äöü",
        ] {
            assert_eq!(password_problem(good, e), None, "{good}");
        }
        assert!(valid_email("a@b.co") && !valid_email("a@b") && !valid_email("a<b>@c.de"));
    }
}
