//! Security Center: the panel's own posture (who can reach it, accounts,
//! second factors, API tokens, failed sign-ins, the gateway control
//! channel). The gateway's configuration is Doctor's (its security area);
//! nothing here repeats those checks. Read-only.

use crate::gateway::Endpoint;
use crate::store::{Store, User};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    Recommendation,
    Warning,
    Critical,
}

/// One finding, in Doctor's words for severity.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub level: Level,
    pub title: &'static str,
    pub detail: String,
    /// What to do, when something is to be done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<&'static str>,
    /// The panel screen that fixes it (`#/security/tokens`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<&'static str>,
}

/// An API token as the posture needs it.
#[derive(Debug, Clone)]
pub struct Token {
    pub name: String,
    pub owner: String,
    pub writes: bool,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked: bool,
}

/// What the assessment reads.
#[derive(Debug, Clone)]
pub struct Facts {
    pub now: i64,
    pub public_url: String,
    /// The panel's host name, when applications behind the gateway answer
    /// at it too ([`crate::guard::shares_its_host`]).
    pub shares_its_host: Option<String>,
    pub allow_networks: usize,
    pub proxy_socket: bool,
    /// Whether a TCP listener serves the API (`--listen off`: none).
    pub tcp: bool,
    /// Whether the web panel is served (`--no-web`: not, terminal mode).
    pub web: bool,
    /// Whether root's socket is on (`--root-socket`, panel and terminal
    /// mode).
    pub root_socket: bool,
    pub browse_roots: usize,
    pub control: Endpoint,
    /// Whether the reader is an owner: only then are paths and addresses of
    /// this machine (the control socket) written out.
    pub show_paths: bool,
    pub users: Vec<User>,
    pub tokens: Vec<Token>,
    /// Failed sign-ins in the last 24 hours, and from how many addresses.
    pub failed_logins: (i64, i64),
}

const DAY: i64 = 86_400;
/// A token with write access unused this long is worth revoking.
const STALE: i64 = 30 * DAY;
/// Failed sign-ins in a day that suggest guessing.
const GUESSING: i64 = 20;

fn list(names: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = names.collect();
    let more = v.len().saturating_sub(5);
    let mut s = v.into_iter().take(5).collect::<Vec<_>>().join(", ");
    if more > 0 {
        s.push_str(&format!(" and {more} more"));
    }
    s
}

fn loopback_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = host.rsplit_once(':').map_or(host, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(host, "localhost" | "127.0.0.1" | "[::1]") || host.starts_with("127.")
}

pub fn assess(f: &Facts) -> Vec<Check> {
    let mut out = Vec::new();
    let mut push = |id, level, title, detail: String, fix, link| {
        out.push(Check {
            id,
            level,
            title,
            detail,
            fix,
            link,
        });
    };

    // Reaching the panel.
    if !f.tcp {
        push(
            "PNL-001",
            Level::Ok,
            "No network listener",
            "the API listens on no TCP port; it is reached through local sockets only".into(),
            None,
            None,
        );
    } else if f.public_url.starts_with("https://") {
        push(
            "PNL-001",
            Level::Ok,
            "Panel address uses HTTPS",
            f.public_url.clone(),
            None,
            None,
        );
    } else if loopback_url(&f.public_url) {
        push(
            "PNL-001",
            Level::Recommendation,
            "Panel address is local HTTP",
            format!(
                "{} is reachable from this machine only; use HTTPS before opening it to the network",
                f.public_url
            ),
            Some(
                "Serve the panel over HTTPS (--tls-cert/--tls-key or through the gateway) and set --public-url https://…",
            ),
            None,
        );
    } else {
        push(
            "PNL-001",
            Level::Critical,
            "Panel address is plain HTTP",
            format!(
                "{}: passwords and session cookies cross the network unencrypted",
                f.public_url
            ),
            Some(
                "Serve the panel over HTTPS (--tls-cert/--tls-key or through the gateway) and set --public-url https://…",
            ),
            None,
        );
    }
    if f.tcp && f.allow_networks == 0 && !loopback_url(&f.public_url) {
        push(
            "PNL-002",
            Level::Recommendation,
            "Any address may reach the panel",
            "no --allow list: every address that reaches the listener sees the sign-in page".into(),
            Some(
                "Limit it with --allow <address or network> (repeatable), for example your office or VPN",
            ),
            None,
        );
    } else {
        push(
            "PNL-002",
            Level::Ok,
            "Who may reach the panel",
            if f.allow_networks == 0 {
                "local only".into()
            } else {
                format!("{} allowed address(es) or network(s)", f.allow_networks)
            },
            None,
            None,
        );
    }
    push(
        "PNL-003",
        Level::Ok,
        "Folder browsing",
        if f.browse_roots == 0 {
            "off".into()
        } else {
            format!(
                "{} root folder(s); system folders, the panel's data and keys are refused",
                f.browse_roots
            )
        },
        None,
        None,
    );
    push(
        "PNL-004",
        Level::Ok,
        "Gateway control channel",
        match &f.control {
            Endpoint::Unix(p) if f.show_paths => format!("Unix socket {}", p.display()),
            Endpoint::Unix(_) => "Unix socket".to_owned(),
            Endpoint::Tcp(a) if f.show_paths => {
                format!("{a} (loopback), bearer token from a 0600 file")
            }
            Endpoint::Tcp(_) => "loopback, bearer token from a 0600 file".to_owned(),
            Endpoint::Remote(..) => format!("{} (mutual TLS 1.3), bearer token sealed", f.control),
        },
        None,
        None,
    );
    if let Some(host) = &f.shares_its_host {
        push(
            "PNL-005",
            Level::Recommendation,
            "The panel shares its host name with applications",
            format!(
                "routes for {host} lead to applications as well; browsers send the panel's cookie to every port of a host name, so whoever runs one of them can take over the session of a signed-in visitor"
            ),
            Some(
                "Give the panel a host name of its own, or a route of its own (tenant \"system\") that names its host.",
            ),
            None,
        );
    }

    // Accounts.
    let active: Vec<&User> = f.users.iter().filter(|u| !u.disabled).collect();
    let no_mfa: Vec<&&User> = active.iter().filter(|u| !u.mfa_enabled).collect();
    if no_mfa.is_empty() {
        push(
            "ACC-001",
            Level::Ok,
            "Second factor",
            format!("all {} active account(s) have one", active.len()),
            None,
            None,
        );
    } else {
        push(
            "ACC-001",
            Level::Warning,
            "Accounts without a second factor",
            format!(
                "{} (asked to set one up at their next sign-in)",
                list(no_mfa.iter().map(|u| u.email.clone()))
            ),
            Some(
                "Ask them to sign in and finish the second-factor setup, or disable accounts no longer used",
            ),
            Some("#/security/users"),
        );
    }
    let breached: Vec<&&User> = active.iter().filter(|u| u.password_breached).collect();
    if !breached.is_empty() {
        push(
            "ACC-002",
            Level::Critical,
            "Passwords found in breach lists",
            list(breached.iter().map(|u| u.email.clone())),
            Some("Have them change the password now; revoke their sessions if in doubt"),
            Some("#/security/users"),
        );
    }
    // People's owner accounts: the terminal-management account (root's
    // socket, in both modes) signs in nowhere and is no second owner.
    let owners = active
        .iter()
        .filter(|u| {
            u.role == crate::rbac::Role::Owner && !crate::accounts::is_terminal_account(&u.email)
        })
        .count();
    let terminal = active
        .iter()
        .any(|u| crate::accounts::is_terminal_account(&u.email));
    if owners == 0 && f.web {
        // The terminal account cannot sign in to the panel: nobody can
        // manage accounts or settings there.
        push(
            "ACC-003",
            Level::Critical,
            "No owner can sign in",
            "no enabled person's owner account: nobody can sign in to the panel as an owner".into(),
            Some(
                "On this server: `sudo ployrix-gateway-admin user create <email> --role owner --data-dir /var/lib/ployrix-gateway-admin`",
            ),
            Some("#/security/users"),
        );
    } else if owners == 0 && terminal {
        push(
            "ACC-003",
            Level::Ok,
            "Owner",
            "the terminal-management account: no password, second factor or token to lose; root manages through its socket".into(),
            None,
            None,
        );
    } else if owners == 1 {
        push(
            "ACC-003",
            Level::Recommendation,
            "One owner",
            "if this account is lost, only the host's recovery command restores access".into(),
            Some("Keep the owner's recovery codes offline, or add a second owner"),
            Some("#/security/users"),
        );
    } else {
        push(
            "ACC-003",
            Level::Ok,
            "Owners",
            format!("{owners} owner account(s)"),
            None,
            None,
        );
    }

    // API tokens.
    let live: Vec<&Token> = f
        .tokens
        .iter()
        .filter(|t| !t.revoked && t.expires_at.is_none_or(|e| e > f.now))
        .collect();
    // A token of the terminal account should not exist (root's socket
    // needs none); it is reported on its own below.
    let (terminal_tokens, live): (Vec<&Token>, Vec<&Token>) = live
        .into_iter()
        .partition(|t| crate::accounts::is_terminal_account(&t.owner));
    let stale: Vec<&&Token> = live
        .iter()
        .filter(|t| t.writes && f.now - t.last_used_at.unwrap_or(t.created_at) > STALE)
        .collect();
    if stale.is_empty() {
        push(
            "TOK-001",
            Level::Ok,
            "API tokens",
            format!(
                "{} active; none with write access idle for 30 days",
                live.len()
            ),
            None,
            None,
        );
    } else {
        push(
            "TOK-001",
            Level::Warning,
            "Idle tokens with write access",
            format!(
                "{} (unused for 30 days or more)",
                list(stale.iter().map(|t| format!("{} of {}", t.name, t.owner)))
            ),
            Some(
                "Revoke tokens nothing uses; give automation read-only tokens where it only reads",
            ),
            Some("#/security/tokens"),
        );
    }
    let expiring: Vec<&&Token> = live
        .iter()
        .filter(|t| t.expires_at.is_some_and(|e| e - f.now <= 7 * DAY))
        .collect();
    if !expiring.is_empty() {
        push(
            "TOK-002",
            Level::Recommendation,
            "Tokens expiring within 7 days",
            list(
                expiring
                    .iter()
                    .map(|t| format!("{} of {}", t.name, t.owner)),
            ),
            Some("Create replacements before automation using them stops"),
            Some("#/security/tokens"),
        );
    }

    if terminal {
        let (level, detail, fix) = match (f.root_socket, terminal_tokens.len()) {
            (true, 0) => (
                Level::Ok,
                "root's socket: the kernel reports the peer and only root is admitted; no password, token or port to steal".to_owned(),
                None,
            ),
            (false, _) => (
                Level::Warning,
                "root's socket is off: `sudo ployrix-gateway manage` cannot connect on this server".to_owned(),
                Some("Run `ployrix-gateway-installer repair` as root to rewrite the service"),
            ),
            (true, n) => (
                Level::Warning,
                format!("{n} live API token(s) for the terminal account; root's socket needs none, so each is a credential that should not exist"),
                Some("Run `ployrix-gateway-installer repair` as root: it revokes them"),
            ),
        };
        push(
            "TRM-001",
            level,
            "Terminal management",
            detail,
            fix,
            Some("#/security/tokens"),
        );
    }

    // Sign-ins.
    let (failed, ips) = f.failed_logins;
    if failed >= GUESSING {
        push(
            "SGN-001",
            Level::Warning,
            "Many failed sign-ins",
            format!(
                "{failed} in the last 24 hours from {ips} address(es); sign-ins are throttled and locked per account and address"
            ),
            Some("Read the audit log; limit who reaches the panel with --allow"),
            Some("#/security/audit"),
        );
    } else {
        push(
            "SGN-001",
            Level::Ok,
            "Failed sign-ins",
            format!("{failed} in the last 24 hours"),
            None,
            Some("#/security/audit"),
        );
    }
    out
}

impl Store {
    /// Failed sign-ins since `since`, and from how many addresses.
    pub async fn failed_logins_since(&self, since: i64) -> crate::store::Result<(i64, i64)> {
        let row: (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COUNT(DISTINCT ip) FROM audit WHERE action = 'login.failed' AND at >= ?",
        )
        .bind(since)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }
}

/// Reads the tokens listing (`Store::api_tokens_of`) into posture tokens.
pub fn tokens(rows: &[serde_json::Value]) -> Vec<Token> {
    rows.iter()
        .map(|r| Token {
            name: r["name"].as_str().unwrap_or_default().to_owned(),
            owner: r["owner"].as_str().unwrap_or_default().to_owned(),
            writes: r["scopes"].as_array().is_some_and(|s| {
                s.iter()
                    .any(|x| x.as_str() != Some("read") && x.as_str() != Some("audit"))
            }),
            created_at: r["created_at"].as_i64().unwrap_or_default(),
            expires_at: r["expires_at"].as_i64(),
            last_used_at: r["last_used_at"].as_i64(),
            revoked: !r["revoked_at"].is_null(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::Role;

    fn user(email: &str, role: Role, mfa: bool) -> User {
        User {
            id: 1,
            email: email.into(),
            role,
            mfa_enabled: mfa,
            disabled: false,
            created_at: 0,
            password_breached: false,
        }
    }

    fn facts() -> Facts {
        Facts {
            now: 100 * DAY,
            public_url: "https://admin.example.com".into(),
            shares_its_host: None,
            allow_networks: 1,
            proxy_socket: false,
            tcp: true,
            web: true,
            root_socket: false,
            browse_roots: 0,
            control: Endpoint::Tcp(([127, 0, 0, 1], 9901).into()),
            show_paths: true,
            users: vec![
                user("a@x.test", Role::Owner, true),
                user("b@x.test", Role::Owner, true),
            ],
            tokens: vec![],
            failed_logins: (0, 0),
        }
    }

    fn level(c: &[Check], id: &str) -> Option<Level> {
        c.iter().find(|c| c.id == id).map(|c| c.level)
    }

    #[test]
    fn a_tidy_panel_is_all_ok() {
        let c = assess(&facts());
        assert!(c.iter().all(|c| c.level == Level::Ok), "{c:?}");
    }

    #[test]
    fn problems_are_named() {
        let mut f = facts();
        f.public_url = "http://admin.example.com".into();
        f.allow_networks = 0;
        f.users = vec![
            user("a@x.test", Role::Owner, true),
            user("b@x.test", Role::Operator, false),
        ];
        f.users[0].password_breached = true;
        f.tokens = tokens(&[
            serde_json::json!({"name": "ci", "owner": "a@x.test", "scopes": ["config_write"], "created_at": 0,
                               "expires_at": 200 * DAY, "last_used_at": DAY, "revoked_at": null}),
            serde_json::json!({"name": "ro", "owner": "a@x.test", "scopes": ["read"], "created_at": 0,
                               "expires_at": 103 * DAY, "last_used_at": null, "revoked_at": null}),
            serde_json::json!({"name": "old", "owner": "a@x.test", "scopes": ["users"], "created_at": 0,
                               "expires_at": 300 * DAY, "last_used_at": null, "revoked_at": 5}),
        ]);
        f.failed_logins = (40, 3);
        let c = assess(&f);
        assert_eq!(level(&c, "PNL-001"), Some(Level::Critical));
        assert_eq!(level(&c, "PNL-002"), Some(Level::Recommendation));
        assert_eq!(level(&c, "ACC-001"), Some(Level::Warning));
        assert_eq!(level(&c, "ACC-002"), Some(Level::Critical));
        assert_eq!(level(&c, "ACC-003"), Some(Level::Recommendation));
        let tok = c.iter().find(|c| c.id == "TOK-001").unwrap();
        assert_eq!(tok.level, Level::Warning);
        assert!(
            tok.detail.contains("ci of a@x.test")
                && !tok.detail.contains("ro of")
                && !tok.detail.contains("old"),
            "{tok:?}"
        );
        assert!(
            c.iter()
                .find(|c| c.id == "TOK-002")
                .unwrap()
                .detail
                .contains("ro of")
        );
        assert_eq!(level(&c, "SGN-001"), Some(Level::Warning));
    }

    #[test]
    fn a_terminal_installation_is_described_not_flagged() {
        let mut f = facts();
        f.public_url = "http://localhost".into();
        f.allow_networks = 0;
        f.tcp = false;
        f.web = false;
        f.root_socket = true;
        f.users = vec![user(crate::accounts::TERMINAL_ACCOUNT, Role::Owner, true)];
        let token = |name: &str, revoked: Option<i64>| {
            serde_json::json!({"name": name, "owner": crate::accounts::TERMINAL_ACCOUNT,
                "scopes": ["read", "config_write", "users"], "created_at": 0,
                "expires_at": null, "last_used_at": null, "revoked_at": revoked})
        };
        f.tokens = tokens(&[token("earlier", Some(5))]);
        let c = assess(&f);
        // No listener, a single owner without credentials, no token: what
        // this mode is.
        assert_eq!(level(&c, "PNL-001"), Some(Level::Ok));
        assert_eq!(level(&c, "PNL-002"), Some(Level::Ok));
        assert_eq!(level(&c, "ACC-003"), Some(Level::Ok));
        assert_eq!(level(&c, "TOK-001"), Some(Level::Ok));
        assert_eq!(level(&c, "TRM-001"), Some(Level::Ok));
        // A live token for it, or the socket off: said.
        f.tokens = tokens(&[token("a", None)]);
        assert_eq!(level(&assess(&f), "TRM-001"), Some(Level::Warning));
        f.tokens = vec![];
        f.root_socket = false;
        assert_eq!(level(&assess(&f), "TRM-001"), Some(Level::Warning));
        // Other installations get no such line.
        assert_eq!(level(&assess(&facts()), "TRM-001"), None);
    }

    #[test]
    fn a_panel_with_roots_socket_is_judged_as_strictly() {
        let mut f = facts();
        f.root_socket = true;
        f.users = vec![
            user("a@x.test", Role::Owner, true),
            user(crate::accounts::TERMINAL_ACCOUNT, Role::Owner, true),
        ];
        let c = assess(&f);
        assert_eq!(level(&c, "TRM-001"), Some(Level::Ok));
        // The terminal account is no second owner: one person is still one.
        assert_eq!(level(&c, "ACC-003"), Some(Level::Recommendation));
        // A live token of the terminal account is flagged here too.
        f.tokens = tokens(&[serde_json::json!({"name": "t",
            "owner": crate::accounts::TERMINAL_ACCOUNT, "scopes": ["read"], "created_at": 0,
            "expires_at": null, "last_used_at": null, "revoked_at": null})]);
        assert_eq!(level(&assess(&f), "TRM-001"), Some(Level::Warning));
        // Two people: owners counted without it.
        f.tokens = vec![];
        f.users.push(user("b@x.test", Role::Owner, true));
        let acc = assess(&f).into_iter().find(|c| c.id == "ACC-003").unwrap();
        assert!(
            acc.level == Level::Ok && acc.detail.starts_with("2 "),
            "{acc:?}"
        );
        // No person's owner left (disabled, or none): with the web panel on
        // nobody can sign in as an owner, which the terminal account does
        // not make up for.
        let mut gone = user("a@x.test", Role::Owner, true);
        gone.disabled = true;
        f.users = vec![
            gone,
            user(crate::accounts::TERMINAL_ACCOUNT, Role::Owner, true),
        ];
        assert_eq!(level(&assess(&f), "ACC-003"), Some(Level::Critical));
        f.users = vec![user(crate::accounts::TERMINAL_ACCOUNT, Role::Owner, true)];
        assert_eq!(level(&assess(&f), "ACC-003"), Some(Level::Critical));
        // Terminal mode (no web panel): the terminal account is the owner.
        f.web = false;
        assert_eq!(level(&assess(&f), "ACC-003"), Some(Level::Ok));
    }

    #[test]
    fn local_http_is_only_a_recommendation() {
        let mut f = facts();
        f.public_url = "http://127.0.0.1:9443".into();
        f.allow_networks = 0;
        let c = assess(&f);
        assert_eq!(level(&c, "PNL-001"), Some(Level::Recommendation));
        assert_eq!(level(&c, "PNL-002"), Some(Level::Ok));
    }
}
