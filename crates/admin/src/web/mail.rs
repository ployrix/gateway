//! Mail from the panel: password-reset links and security notices. SMTP
//! settings live in the database, the password sealed; nothing is sent
//! while they are missing.

use super::Shared;
use crate::smtp;
use crate::store::{Result, Store, StoreError, User};
use serde::{Deserialize, Serialize};

/// What an owner sets; `password` is write-only (sealed at rest, never
/// returned).
#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    /// `tls` (implicit), `starttls` or `none` (loopback only).
    pub security: String,
    #[serde(default)]
    pub username: String,
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    pub from: String,
}

/// Without the password.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("from", &self.from)
            .finish()
    }
}

const KEY: &str = "smtp";
const SECRET: &str = "smtp_password";

impl Settings {
    pub fn check(&self) -> std::result::Result<(), String> {
        if self.host.trim().is_empty()
            || self.host.len() > 253
            || self.host.contains(char::is_whitespace)
        {
            return Err("SMTP host is not valid".into());
        }
        if self.port == 0 {
            return Err("SMTP port is not valid".into());
        }
        if smtp::Security::parse(&self.security).is_none() {
            return Err("security must be tls, starttls or none".into());
        }
        if !smtp::valid_address(&self.from) {
            return Err("the sender address is not valid".into());
        }
        Ok(())
    }
}

impl Settings {
    /// Whether these new settings (without a password) would send the
    /// stored password of `old` somewhere it was not given for: another
    /// server, port, user name or TLS mode.
    pub fn needs_password_again(&self, old: &Settings) -> bool {
        self.password.is_none()
            && old.password.as_deref().is_some_and(|p| !p.is_empty())
            && (!self.host.trim().eq_ignore_ascii_case(old.host.trim())
                || self.port != old.port
                || self.username != old.username
                || !self.security.eq_ignore_ascii_case(&old.security))
    }
}

pub async fn load(store: &Store) -> Result<Option<Settings>> {
    let Some(text) = store.setting(KEY).await? else {
        return Ok(None);
    };
    if text.is_empty() {
        return Ok(None);
    }
    let mut s: Settings =
        serde_json::from_str(&text).map_err(|e| StoreError::Other(e.to_string()))?;
    s.password = match store.setting(SECRET).await? {
        Some(sealed) if !sealed.is_empty() => Some(
            String::from_utf8(store.open_sealed("smtp", "password", &sealed)?)
                .map_err(|_| StoreError::Other("sealed SMTP password is damaged".into()))?,
        ),
        _ => None,
    };
    Ok(Some(s))
}

/// Stores the settings; `password: None` keeps the stored one, `Some("")`
/// removes it.
pub async fn save(store: &Store, s: &Settings) -> Result<()> {
    s.check().map_err(StoreError::Other)?;
    store
        .set_setting(
            KEY,
            &serde_json::to_string(s).map_err(|e| StoreError::Other(e.to_string()))?,
        )
        .await?;
    match s.password.as_deref() {
        None => {}
        Some("") => store.set_setting(SECRET, "").await?,
        Some(p) => {
            let sealed = store.seal("smtp", "password", p.as_bytes())?;
            store.set_setting(SECRET, &sealed).await?;
        }
    }
    Ok(())
}

pub async fn configured(store: &Store) -> Result<bool> {
    Ok(load(store).await?.is_some())
}

/// Sends one message (blocking SMTP on a worker thread, bounded by the
/// client's own timeouts).
pub async fn send(
    store: &Store,
    to: &str,
    subject: &str,
    body: &str,
) -> std::result::Result<(), String> {
    let s = load(store)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "email is not set up".to_owned())?;
    let to = vec![to.to_owned()];
    let subject = subject.to_owned();
    let body = body.to_owned();
    tokio::task::spawn_blocking(move || {
        let security = smtp::Security::parse(&s.security).ok_or("bad security")?;
        let server = smtp::Server {
            host: &s.host,
            port: s.port,
            security,
            username: (!s.username.is_empty()).then_some(s.username.as_str()),
            password: s.password.as_deref(),
        };
        let mail = smtp::Mail {
            from: &s.from,
            to: &to,
            subject: &subject,
            body: &body,
        };
        smtp::send(&server, &mail, smtp::default_roots())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A security notice to the account; failures are logged, never fatal.
pub async fn notify(st: &Shared, user: &User, subject: &str, body: &str) {
    match configured(&st.store).await {
        Ok(true) => {
            if let Err(e) = send(&st.store, &user.email, subject, body).await {
                tracing::warn!(error = %e, "security notice not sent");
            }
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "mail settings"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_is_neither_shown_nor_written() {
        let s = Settings {
            host: "mail.example.com".into(),
            port: 587,
            security: "starttls".into(),
            username: "u".into(),
            password: Some("hunter2-in-clear".into()),
            from: "gw@example.com".into(),
        };
        let shown = format!("{s:?} {}", serde_json::to_string(&s).expect("json"));
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}
