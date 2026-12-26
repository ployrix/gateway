//! Admin process of a standalone Ployrix Gateway (ADR G0008): accounts with
//! MFA, roles, sessions, API tokens, configuration history and an embedded
//! panel. It changes traffic only through the gateway's admin API and never
//! sits on the request path.

pub mod accounts;
pub mod alerts;
pub mod backup;
pub mod breached;
pub mod browse;
pub mod cache;
pub mod certs;
pub mod cli;
pub mod client;
pub mod doctor;
pub mod domains;
pub mod earlier;
pub mod enroll;
mod folders;
pub mod gateway;
pub mod geoip;
pub mod guard;
pub mod host;
pub mod inspect;
pub mod labels;
pub mod limits;
pub mod middleware_sets;
pub mod migrate;
pub mod nodes;
pub mod outbound;
pub mod passkey;
pub mod pki;
pub mod posture;
pub mod presets;
pub mod preview;
pub mod qr;
pub mod rbac;
pub mod release;
pub mod rollout;
pub mod shared_usage;
pub mod sites;
pub(crate) mod smtp;
pub mod store;
pub mod topology;
pub mod traffic;
pub mod versions;
pub mod waf;
pub mod watching;
pub mod web;

/// The file holding the one-time token that creates the first account.
pub const SETUP_TOKEN_FILE: &str = "setup-token";

/// While no account exists: a new one-time setup token, its hash stored and
/// the token written (0600) to the data directory for the operator to read.
/// Returns the file's path. The token itself is never logged.
pub async fn setup_token_issue(store: &store::Store) -> store::Result<Option<std::path::PathBuf>> {
    if store.user_count().await? != 0 {
        return Ok(None);
    }
    let token = ployrix_security::random_token()
        .map_err(|_| store::StoreError::Other("no randomness available".into()))?;
    let path = store.dir().join(SETUP_TOKEN_FILE);
    let _ = std::fs::remove_file(&path);
    store::write_private(&path, format!("{token}\n").as_bytes())?;
    store
        .set_setting("setup_token_hash", &ployrix_security::token_hash(&token))
        .await?;
    Ok(Some(path))
}

/// Removes the setup-token file once the first account exists.
pub fn setup_token_remove(store: &store::Store) {
    let _ = std::fs::remove_file(store.dir().join(SETUP_TOKEN_FILE));
}
