//! Sign-in, the second factor, sessions, password changes and resets.
//!
//! A browser signs in with email and password and gets a session cookie
//! that is only half valid; the second factor (a TOTP code or a recovery
//! code) replaces it with a new, fully valid one. An account without a
//! second factor can do nothing but enroll one.

use super::{ApiError, ApiResult, Shared, client_ip, mail};
use crate::accounts::{REAUTH_SECS, Session};
use crate::rbac::Permission;
use crate::store::{User, now};
use actix_web::cookie::{Cookie, SameSite};
use actix_web::dev::Payload;
use actix_web::{FromRequest, HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;

/// Over HTTPS: bound to the exact host, `Secure`, path `/`.
pub const SESSION_COOKIE_SECURE: &str = "__Host-pgw_session";
/// Over plain HTTP to loopback (development and SSH tunnels).
pub const SESSION_COOKIE_PLAIN: &str = "pgw_session";

fn cookie_name(st: &Shared) -> &'static str {
    if st.panel.secure() {
        SESSION_COOKIE_SECURE
    } else {
        SESSION_COOKIE_PLAIN
    }
}

fn session_cookie(st: &Shared, value: &str) -> Cookie<'static> {
    Cookie::build(cookie_name(st), value.to_owned())
        .path("/")
        .http_only(true)
        .secure(st.panel.secure())
        .same_site(SameSite::Strict)
        .finish()
}

fn cleared_cookie(st: &Shared) -> Cookie<'static> {
    let mut c = session_cookie(st, "");
    c.make_removal();
    c
}

fn user_agent(req: &HttpRequest) -> String {
    req.headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

/// Reserves an attempt on every key before the check it guards (one
/// atomic statement each, see [`crate::store::Store::attempt`]); 429 when a
/// key is blocked.
pub(super) async fn reserve(st: &Shared, keys: &[&str]) -> ApiResult<()> {
    for k in keys {
        let wait = st.store.attempt(k).await?;
        if wait > 0 {
            return Err(ApiError::new(
                429,
                format!("too many attempts; try again in {wait} s"),
            ));
        }
    }
    Ok(())
}

/// As [`reserve`] for a key that only limits how often something is asked
/// for and is never cleared by a success.
async fn reserve_rate(st: &Shared, key: &str) -> ApiResult<()> {
    let wait = st.store.attempt_rate(key).await?;
    if wait > 0 {
        return Err(ApiError::new(
            429,
            format!("too many attempts; try again in {wait} s"),
        ));
    }
    Ok(())
}

/// An email address as a caller without an account gave it: trimmed, and
/// refused when it is longer than any address can be, before it becomes
/// part of a throttle key, an audit entry or a lookup.
fn given_email(email: &str) -> ApiResult<&str> {
    let email = email.trim();
    if email.len() > crate::accounts::MAX_EMAIL_BYTES {
        return Err(ApiError::bad("this is not an email address (too long)"));
    }
    Ok(email)
}

/// After a successful check: the keys start from zero again.
pub(super) async fn clear(st: &Shared, keys: &[&str]) -> ApiResult<()> {
    for k in keys {
        st.store.login_succeeded(k).await?;
    }
    Ok(())
}

/// Mutations from a browser need the session's CSRF token in
/// `X-CSRF-Token` and, when the browser sends one, an `Origin` equal to
/// the panel's. The refusal says which: a panel opened at another address
/// than `--public-url` (an IP instead of the name) fails on the origin.
fn csrf_check(req: &HttpRequest, st: &Shared, s: &Session) -> ApiResult<()> {
    if matches!(
        *req.method(),
        actix_web::http::Method::GET | actix_web::http::Method::HEAD
    ) {
        return Ok(());
    }
    origin_check(req, st)?;
    let ok = req
        .headers()
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| ployrix_security::constant_time_eq(t.as_bytes(), s.csrf.as_bytes()));
    if ok {
        Ok(())
    } else {
        Err(ApiError::forbidden("missing or wrong CSRF token"))
    }
}

/// When the browser sends an `Origin`, it must be the panel's. Every
/// browser mutation passes here: those of a session through
/// [`csrf_check`], and the steps that start one (setup and sign-in), which
/// have no session or CSRF token yet. A page elsewhere could otherwise
/// sign this browser in to an account of its choosing (login CSRF): the
/// half session's `SameSite=Strict` cookie is set by the answer whatever
/// site sent the request.
fn origin_check(req: &HttpRequest, st: &Shared) -> ApiResult<()> {
    // Scheme and host are case-insensitive (the panel's address is kept in
    // lowercase, and browsers send lowercase); the port must be the same.
    if let Some(o) = req.headers().get("origin")
        && !o
            .to_str()
            .is_ok_and(|o| o.eq_ignore_ascii_case(st.panel.origin()))
    {
        // The request's own Origin is not echoed back.
        return Err(ApiError::forbidden(format!(
            "this page is not open at the panel's address: the panel accepts only pages from the origin {0}, so open the panel at exactly {0} (its --public-url; over an SSH tunnel keep the same address and port, e.g. ssh -L 9443:127.0.0.1:9443 for http://127.0.0.1:9443, not localhost or another port)",
            st.panel.origin()
        )));
    }
    Ok(())
}

/// A browser session, signed in with the password (the second factor may
/// still be missing). For the sign-in and enrollment steps only.
#[derive(Debug)]
pub struct Pending {
    pub user: User,
    pub session: Session,
    pub ip: String,
}

/// Who acts: a fully signed-in session (password and second factor) or an
/// API token; and what they may do.
#[derive(Debug)]
pub struct Actor {
    pub user: User,
    pub permissions: Vec<Permission>,
    /// `None` for API tokens.
    pub session: Option<Session>,
    pub ip: String,
}

impl Actor {
    pub fn need(&self, p: Permission) -> ApiResult<()> {
        if self.permissions.contains(&p) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "this needs the {p:?} permission"
            )))
        }
    }

    /// Sensitive operations: a session must have given its password (or a
    /// code) in the last minutes; API tokens may not do them at all.
    pub fn need_recent_auth(&self) -> ApiResult<()> {
        match &self.session {
            Some(s) if now() - s.reauth_at <= REAUTH_SECS => Ok(()),
            Some(_) => Err(ApiError::new(401, "confirm your password first").with_reason("reauth")),
            None if self.ip == super::ROOT_PEER => Err(ApiError::forbidden(
                "this needs a person signed in to the web panel; on this server use the host command (ployrix-gateway-admin user/backup)",
            )),
            None => Err(ApiError::forbidden("API tokens cannot do this; sign in")),
        }
    }

    /// Whether the caller may do what is kept to owners outside the
    /// configuration document (managing the host, seeing provider key
    /// paths): a signed-in owner, or an owner's API token that carries the
    /// Settings scope. A token is only what its scopes say, so one made for
    /// reading does not act as an owner because its account is one.
    pub fn is_owner(&self) -> bool {
        self.user.role == crate::rbac::Role::Owner
            && (self.session.is_some() || self.permissions.contains(&Permission::Settings))
    }

    /// The caller's browser session. Managing one's own sign-ins (sessions,
    /// passkeys) is not something an API token's scopes can grant.
    pub fn need_session(&self) -> ApiResult<&Session> {
        self.session
            .as_ref()
            .ok_or_else(|| ApiError::forbidden("API tokens cannot do this; sign in"))
    }

    pub fn name(&self) -> String {
        match &self.session {
            Some(_) => self.user.email.clone(),
            None if self.ip == super::ROOT_PEER => format!("{} (root)", self.user.email),
            None => format!("{} (API token)", self.user.email),
        }
    }
}

impl ApiError {
    /// Adds a machine-readable reason (the panel asks for the password on
    /// `reauth`).
    fn with_reason(mut self, reason: &str) -> Self {
        self.message = format!("{} [{reason}]", self.message);
        self
    }
}

async fn session_of(req: &HttpRequest, st: &Shared) -> ApiResult<Option<(User, Session)>> {
    let Some(c) = req.cookie(cookie_name(st)) else {
        return Ok(None);
    };
    let Some(s) = st.store.session(c.value()).await? else {
        return Ok(None);
    };
    csrf_check(req, st, &s)?;
    let Some(u) = st.store.user(s.user_id).await? else {
        return Ok(None);
    };
    only_on_roots_socket(&u)?;
    Ok(Some((u, s)))
}

/// Refuses a session or an API token of the terminal account. It acts as
/// the root peer of root's socket and nowhere else: a cookie or a token
/// that names it (left from an earlier version, or put into the store by
/// hand) is no way in, on any listener. Requests on root's socket never
/// come here: the kernel's word is taken before any credential is read.
fn only_on_roots_socket(user: &User) -> ApiResult<()> {
    if crate::accounts::is_terminal_account(&user.email) {
        return Err(ApiError::forbidden(
            "the terminal account acts only on root's socket (`sudo ployrix-gateway manage` on the server); sessions and API tokens of it are not accepted",
        ));
    }
    Ok(())
}

impl FromRequest for Pending {
    type Error = ApiError;
    type Future = Pin<Box<dyn Future<Output = ApiResult<Self>>>>;
    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move {
            let st: &Shared = req
                .app_data()
                .ok_or_else(|| ApiError::new(500, "no state"))?;
            let (user, session) = session_of(&req, st)
                .await?
                .ok_or_else(ApiError::unauthorized)?;
            Ok(Pending {
                user,
                session,
                ip: client_ip(&req, &st.panel),
            })
        })
    }
}

impl FromRequest for Actor {
    type Error = ApiError;
    type Future = Pin<Box<dyn Future<Output = ApiResult<Self>>>>;
    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move {
            let st: &Shared = req
                .app_data()
                .ok_or_else(|| ApiError::new(500, "no state"))?;
            let ip = client_ip(&req, &st.panel);
            // Root's socket: the kernel vouched for the peer when it
            // connected (untrusted peers never get this far). It acts as
            // the terminal account with that role's permissions; no
            // token, cookie or password is involved.
            if req
                .conn_data::<super::RootPeer>()
                .is_some_and(|p| p.trusted)
            {
                let user = st
                    .store
                    .user_by_email(crate::accounts::TERMINAL_ACCOUNT)
                    .await?
                    .filter(|u| !u.disabled)
                    .ok_or_else(|| {
                        ApiError::new(
                            503,
                            "the terminal account is missing or disabled; run `ployrix-gateway-installer repair`",
                        )
                    })?;
                return Ok(Actor {
                    permissions: user.role.permissions(),
                    user,
                    session: None,
                    ip,
                });
            }
            if let Some(token) = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
            {
                let (user, permissions) =
                    st.store.api_token(token.trim()).await?.ok_or_else(|| {
                        ApiError::new(401, "unknown, revoked or expired API token")
                    })?;
                only_on_roots_socket(&user)?;
                return Ok(Actor {
                    user,
                    permissions,
                    session: None,
                    ip,
                });
            }
            let (user, session) = session_of(&req, st)
                .await?
                .ok_or_else(ApiError::unauthorized)?;
            if !user.mfa_enabled {
                return Err(ApiError::forbidden(
                    "set up two-factor authentication first [enroll]",
                ));
            }
            if !session.mfa_passed {
                return Err(ApiError::new(401, "enter your two-factor code [mfa]"));
            }
            Ok(Actor {
                permissions: user.role.permissions(),
                user,
                session: Some(session),
                ip,
            })
        })
    }
}

pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1/auth")
            .route("/state", web::get().to(state))
            .route("/setup", web::post().to(setup))
            .route("/login", web::post().to(login))
            .route("/mfa", web::post().to(mfa))
            .route("/mfa/passkey/begin", web::post().to(mfa_passkey_begin))
            .route("/mfa/passkey", web::post().to(mfa_passkey))
            .route("/passkeys", web::get().to(passkeys))
            .route("/passkeys/begin", web::post().to(passkey_add_begin))
            .route("/passkeys/finish", web::post().to(passkey_add_finish))
            .route("/passkeys/{id}", web::delete().to(passkey_remove))
            .route("/enroll/begin", web::post().to(enroll_begin))
            .route("/enroll/confirm", web::post().to(enroll_confirm))
            .route("/logout", web::post().to(logout))
            .route("/me", web::get().to(me))
            .route("/reauth", web::post().to(reauth))
            .route("/password", web::post().to(change_password))
            .route("/recovery-codes", web::post().to(regenerate_codes))
            .route("/sessions", web::get().to(sessions))
            .route("/sessions/revoke-others", web::post().to(revoke_others))
            .route("/sessions/{id}", web::delete().to(revoke_session))
            .route("/forgot", web::post().to(forgot))
            .route("/reset", web::post().to(reset)),
    );
}

/// What the sign-in page needs to know: whether an account exists at all
/// and whether this browser is (half) signed in.
async fn state(req: HttpRequest, st: Shared) -> ApiResult<HttpResponse> {
    let setup = st.store.user_count().await? == 0;
    let s = match session_of(&req, &st).await {
        Ok(Some((u, s))) => {
            let next = if !u.mfa_enabled {
                "enroll"
            } else if !s.mfa_passed {
                "mfa"
            } else {
                ""
            };
            // At the second step: whether a passkey can replace the code.
            let passkey = next == "mfa"
                && st.passkeys.unavailable().is_none()
                && st.store.passkey_count(u.id).await? > 0;
            json!({"signed_in": s.mfa_passed && u.mfa_enabled, "next": next, "passkey": passkey})
        }
        _ => json!({"signed_in": false, "next": "login"}),
    };
    Ok(HttpResponse::Ok().json(json!({"needs_setup": setup, "session": s, "email_recovery": mail::configured(&st.store).await?})))
}

#[derive(Deserialize)]
struct Setup {
    setup_token: String,
    email: String,
    password: String,
}

/// The first account (an owner), only while none exists and only with the
/// one-time setup token the admin process wrote to its data directory (so
/// whoever reaches the panel first cannot claim it).
async fn setup(req: HttpRequest, st: Shared, body: web::Json<Setup>) -> ApiResult<HttpResponse> {
    origin_check(&req, &st)?;
    let ip = client_ip(&req, &st.panel);
    let ip_key = format!("ip:{}", super::throttle_address(&ip));
    reserve(&st, &[&ip_key]).await?;
    if st.store.user_count().await? != 0 {
        return Err(ApiError::new(409, "the first account exists already"));
    }
    let expected = st
        .store
        .setting("setup_token_hash")
        .await?
        .unwrap_or_default();
    let given = ployrix_security::token_hash(body.setup_token.trim());
    if expected.is_empty()
        || !ployrix_security::constant_time_eq(expected.as_bytes(), given.as_bytes())
    {
        return Err(ApiError::forbidden(
            "wrong setup token (see the admin log or the setup-token file)",
        ));
    }
    clear(&st, &[&ip_key]).await?;
    let email = given_email(&body.email)?;
    refuse_breached(&st, &body.password, email, &ip).await?;
    // Created only if there is still no account: of several setups that
    // passed the checks above together, one makes the owner.
    let u = st
        .store
        .create_first_owner(email, &body.password)
        .await?
        .ok_or_else(|| ApiError::new(409, "the first account exists already"))?;
    st.store.set_setting("setup_token_hash", "").await?;
    crate::setup_token_remove(&st.store);
    st.store
        .audit(&u.email, "account.setup", &u.email, json!({}), &ip)
        .await?;
    let (token, csrf) = st
        .store
        .session_create(u.id, false, &ip, &user_agent(&req))
        .await?;
    Ok(HttpResponse::Ok()
        .cookie(session_cookie(&st, &token))
        .json(json!({"next": "enroll", "csrf": csrf})))
}

#[derive(Deserialize)]
struct Login {
    email: String,
    password: String,
}

/// Same answer and about the same time for a wrong password, an unknown
/// account and a disabled one.
///
/// Failures are counted, with blocks that grow, per client address and per
/// account from that address: five tries, then waits of 30 s doubling to
/// 15 minutes, remembered for a day. So an address that guesses is shut
/// out, of that account and in general, while the account's holder still
/// signs in from another address: knowing an email address is not enough
/// to keep its account signed out. Across all addresses an account's
/// failures only slow its sign-ins down (a wait of 1 to 8 s before the
/// password is checked, after twenty failures), and never count against
/// the holder's address.
///
/// While an account is slowed down its passwords are checked one at a
/// time, each after the wait: guesses sent from many addresses at once
/// queue behind each other instead of all being checked after one wait.
/// A sign-in waits up to 30 s for its turn (first come, first served);
/// when the turn does not come it is answered 429 and the next try queues
/// again. The address's own limits are checked, and the try counted
/// against them, before it gets a place; the account's count of failures
/// is untouched by a turn that did not come. One address (an IPv6 /64) has one
/// place in an account's queue: a second sign-in from it while the first
/// waits or is checked is answered 429 at once. An address the account
/// signed in from with the right password in the last 30 days (remembered
/// in memory, so since the panel started) does not queue: it waits the
/// account's delay and is checked, so guesses kept in the queue from other
/// addresses do not keep the account's holder out. Passkey sign-in and the
/// reset link do not take part in this queue.
async fn login(req: HttpRequest, st: Shared, body: web::Json<Login>) -> ApiResult<HttpResponse> {
    origin_check(&req, &st)?;
    let ip = client_ip(&req, &st.panel);
    let email = given_email(&body.email)?.to_lowercase();
    // A few sign-ins in flight per address: each holds an Argon2 slot.
    // Per address: an IPv4 address, or the /64 of an IPv6 one.
    let from = super::throttle_address(&ip);
    let _slot = st
        .store
        .limits
        .login_in_flight
        .enter(&from)
        .ok_or_else(|| {
            ApiError::new(
                429,
                "too many sign-ins at once from this address; wait a moment",
            )
        })?;
    let (ip_key, pair_key, user_key) = (
        format!("ip:{from}"),
        format!("login:{email}|{from}"),
        format!("user:{email}"),
    );
    // The address's own limits first: an address that is blocked gets no
    // place in the account's queue.
    reserve(&st, &[&ip_key, &pair_key]).await?;
    let wait = crate::accounts::account_delay_secs(st.store.attempt_count(&user_key).await?);
    let limits = &st.store.limits;
    let known = wait > 0
        && limits
            .known_sign_in_origins
            .knows(&user_key, &from, crate::store::now());
    let _turn = if wait > 0 && !known {
        use crate::limits::NoTurn;
        Some(
            limits
                .slowed_password_checks
                .take(&user_key, &from, limits.slowed_turn_wait)
                .await
                .map_err(|why| {
                    ApiError::new(
                        429,
                        match why {
                            NoTurn::AlreadyQueued => {
                                "a sign-in for this account from this address is being checked already; wait for its answer"
                            }
                            NoTurn::TimedOut => {
                                "sign-ins for this account are being checked one at a time; try again in a moment"
                            }
                        },
                    )
                })?,
        )
    } else {
        None
    };
    if wait > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(wait.unsigned_abs())).await;
    }
    let keys = [ip_key.as_str(), pair_key.as_str(), user_key.as_str()];
    let Some(user) = st.store.check_password(&email, &body.password).await? else {
        st.store
            .audit(&email, "login.failed", &email, json!({}), &ip)
            .await?;
        return Err(ApiError::new(401, "wrong email or password"));
    };
    clear(&st, &keys).await?;
    st.store
        .limits
        .known_sign_in_origins
        .remember(&user_key, &from, crate::store::now());
    flag_if_breached(&st, &user, &body.password, &ip);
    let (token, csrf) = st
        .store
        .session_create(user.id, false, &ip, &user_agent(&req))
        .await?;
    st.store
        .audit(&user.email, "login.password", &user.email, json!({}), &ip)
        .await?;
    Ok(HttpResponse::Ok()
        .cookie(session_cookie(&st, &token))
        .json(json!({"next": if user.mfa_enabled { "mfa" } else { "enroll" }, "csrf": csrf})))
}

#[derive(Deserialize)]
struct Code {
    #[serde(default)]
    code: String,
    #[serde(default)]
    recovery_code: String,
}

/// Checks a TOTP code or a recovery code of `user`, with the sign-in
/// throttle on the account, whatever the address (five tries, then growing
/// blocks that are remembered for a day: about a hundred tries a day).
async fn second_factor(st: &Shared, user: &User, c: &Code, ip: &str) -> ApiResult<&'static str> {
    let key = format!("mfa:{}", user.id);
    reserve(st, &[&key]).await?;
    let how = if !c.recovery_code.trim().is_empty() {
        st.store
            .recovery_use(user.id, &c.recovery_code)
            .await?
            .then_some("recovery_code")
    } else {
        st.store
            .totp_check(user.id, &c.code)
            .await?
            .then_some("totp")
    };
    match how {
        Some(h) => {
            clear(st, &[&key]).await?;
            Ok(h)
        }
        None => {
            st.store
                .audit(&user.email, "mfa.failed", &user.email, json!({}), ip)
                .await?;
            Err(ApiError::new(401, "wrong or already used code"))
        }
    }
}

/// The second step of sign-in: a new session id replaces the half one.
async fn mfa(
    req: HttpRequest,
    st: Shared,
    p: Pending,
    body: web::Json<Code>,
) -> ApiResult<HttpResponse> {
    if !p.user.mfa_enabled {
        return Err(ApiError::bad("set up two-factor authentication first"));
    }
    let how = second_factor(&st, &p.user, &body, &p.ip).await?;
    signed_in(&req, &st, &p, how).await
}

/// The second factor was given: a new, full session replaces the half one.
async fn signed_in(
    req: &HttpRequest,
    st: &Shared,
    p: &Pending,
    how: &str,
) -> ApiResult<HttpResponse> {
    st.passkeys.forget(&p.session.id_hash);
    st.store.session_delete(&p.session.id_hash).await?;
    let (token, csrf) = st
        .store
        .session_create(p.user.id, true, &p.ip, &user_agent(req))
        .await?;
    st.store
        .audit(
            &p.user.email,
            "login",
            &p.user.email,
            json!({"factor": how}),
            &p.ip,
        )
        .await?;
    let left = st.store.recovery_left(p.user.id).await?;
    if how == "recovery_code" {
        mail::notify(st, &p.user, "A recovery code was used", &format!("A recovery code was used to sign in to the Ployrix Gateway admin panel from {}. {left} codes are left. If this was not you, change your password and replace your second factor now.", p.ip)).await;
    }
    Ok(HttpResponse::Ok()
        .cookie(session_cookie(st, &token))
        .json(json!({"recovery_codes_left": left, "csrf": csrf})))
}

/// Signing in with a passkey instead of the TOTP code: the browser's
/// `navigator.credentials.get` options for the account's passkeys.
async fn mfa_passkey_begin(st: Shared, p: Pending) -> ApiResult<HttpResponse> {
    if !p.user.mfa_enabled || p.session.mfa_passed {
        return Err(ApiError::bad("no second step is waiting"));
    }
    let options = st
        .passkeys
        .sign_in_begin(&st.store, &p.session.id_hash, p.user.id)
        .await?
        .ok_or_else(|| ApiError::bad("this account has no passkey; enter the code"))?;
    Ok(HttpResponse::Ok().json(options))
}

/// The passkey's answer; counted and blocked like wrong codes.
async fn mfa_passkey(
    req: HttpRequest,
    st: Shared,
    p: Pending,
    body: web::Json<webauthn_rs::prelude::PublicKeyCredential>,
) -> ApiResult<HttpResponse> {
    if !p.user.mfa_enabled || p.session.mfa_passed {
        return Err(ApiError::bad("no second step is waiting"));
    }
    let key = format!("mfa:{}", p.user.id);
    reserve(&st, &[&key]).await?;
    let Some(name) = st
        .passkeys
        .sign_in_finish(&st.store, &p.session.id_hash, p.user.id, &body)
        .await?
    else {
        st.store
            .audit(
                &p.user.email,
                "mfa.failed",
                &p.user.email,
                json!({"factor": "passkey"}),
                &p.ip,
            )
            .await?;
        return Err(ApiError::new(
            401,
            "the passkey was not accepted; try again or enter the code",
        ));
    };
    clear(&st, &[&key]).await?;
    tracing::debug!(passkey = %name, "passkey sign-in");
    signed_in(&req, &st, &p, "passkey").await
}

/// The account's passkeys (never the credential itself).
async fn passkeys(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need_session()?;
    let list: Vec<_> = st
        .store
        .passkeys(a.user.id)
        .await?
        .into_iter()
        .map(|k| json!({"id": k.id, "name": k.name, "created_at": k.created_at, "last_used_at": k.last_used_at}))
        .collect();
    Ok(HttpResponse::Ok().json(json!({
        "passkeys": list,
        "unavailable": st.passkeys.unavailable(),
        "max": crate::passkey::MAX_PER_USER,
    })))
}

fn session_id(a: &Actor) -> ApiResult<&str> {
    a.need_session().map(|s| s.id_hash.as_str())
}

/// Starts adding a passkey: a full session that confirmed its password in
/// the last minutes.
async fn passkey_add_begin(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need_recent_auth()?;
    let options = st
        .passkeys
        .register_begin(&st.store, session_id(&a)?, a.user.id, &a.user.email)
        .await?;
    Ok(HttpResponse::Ok().json(options))
}

#[derive(Deserialize)]
struct NewPasskey {
    name: String,
    credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
}

async fn passkey_add_finish(
    st: Shared,
    a: Actor,
    body: web::Json<NewPasskey>,
) -> ApiResult<HttpResponse> {
    a.need_recent_auth()?;
    let id = st
        .passkeys
        .register_finish(
            &st.store,
            session_id(&a)?,
            a.user.id,
            &body.name,
            &body.credential,
        )
        .await?;
    let name = body.name.trim();
    st.store
        .audit(
            &a.name(),
            "passkey.added",
            &a.user.email,
            json!({"name": name}),
            &a.ip,
        )
        .await?;
    mail::notify(&st, &a.user, "A passkey was added", &format!("The passkey \"{name}\" was added to your Ployrix Gateway admin account from {}. If this was not you, remove it and change your password now.", a.ip)).await;
    Ok(HttpResponse::Ok().json(json!({"id": id})))
}

async fn passkey_remove(st: Shared, a: Actor, id: web::Path<i64>) -> ApiResult<HttpResponse> {
    a.need_recent_auth()?;
    let name = st
        .store
        .passkey_delete(a.user.id, *id)
        .await?
        .ok_or_else(|| ApiError::new(404, "no such passkey"))?;
    st.store
        .audit(
            &a.name(),
            "passkey.removed",
            &a.user.email,
            json!({"name": name}),
            &a.ip,
        )
        .await?;
    mail::notify(&st, &a.user, "A passkey was removed", &format!("The passkey \"{name}\" was removed from your Ployrix Gateway admin account from {}. If this was not you, change your password now.", a.ip)).await;
    Ok(HttpResponse::Ok().json(json!({})))
}

/// Starts enrolling a second factor. Without one yet: right after the
/// password. Replacing one: only from a full session that confirmed the
/// password recently and gives a current code.
async fn enroll_begin(
    req: HttpRequest,
    st: Shared,
    body: Option<web::Json<Code>>,
) -> ApiResult<HttpResponse> {
    let p = Pending::from_request(&req, &mut Payload::None).await?;
    if p.user.mfa_enabled {
        if !p.session.mfa_passed || now() - p.session.reauth_at > REAUTH_SECS {
            return Err(ApiError::new(401, "confirm your password first [reauth]"));
        }
        let c = body.map(web::Json::into_inner).unwrap_or(Code {
            code: String::new(),
            recovery_code: String::new(),
        });
        second_factor(&st, &p.user, &c, &p.ip).await?;
    }
    let (uri, secret) = st.store.totp_begin(&p.user).await?;
    let (side, path) = crate::qr::svg_path(&uri).ok_or_else(|| ApiError::new(500, "QR code"))?;
    Ok(HttpResponse::Ok()
        .json(json!({"otpauth": uri, "secret": secret, "qr": {"side": side, "path": path}})))
}

/// Activates the new second factor with its first code; returns the
/// recovery codes once. The session becomes a full one (new id).
async fn enroll_confirm(
    req: HttpRequest,
    st: Shared,
    p: Pending,
    body: web::Json<Code>,
) -> ApiResult<HttpResponse> {
    let replacing = p.user.mfa_enabled;
    if replacing && !p.session.mfa_passed {
        return Err(ApiError::unauthorized());
    }
    // Replacing asks for the password again, here as when it began.
    if replacing && now() - p.session.reauth_at > REAUTH_SECS {
        return Err(ApiError::new(401, "confirm your password first [reauth]"));
    }
    // Counted like every other second-factor check of the account: the
    // code of the waiting secret is as guessable as any.
    let key = format!("mfa:{}", p.user.id);
    reserve(&st, &[&key]).await?;
    let codes = st.store.totp_confirm(&p.user, &body.code).await?.ok_or_else(|| {
        ApiError::new(
            401,
            "wrong code, or the setup was started more than 10 minutes ago; check the time on your device or start again",
        )
    })?;
    clear(&st, &[&key]).await?;
    if replacing {
        // Whoever else is signed in to the account passed the factor that
        // was just replaced.
        st.store.sessions_revoke(p.user.id, None).await?;
    }
    st.store.session_delete(&p.session.id_hash).await?;
    let (token, csrf) = st
        .store
        .session_create(p.user.id, true, &p.ip, &user_agent(&req))
        .await?;
    st.store
        .audit(
            &p.user.email,
            if replacing {
                "mfa.replaced"
            } else {
                "mfa.enrolled"
            },
            &p.user.email,
            json!({}),
            &p.ip,
        )
        .await?;
    mail::notify(&st, &p.user, "Two-factor authentication changed", &format!("A new authenticator was set up for your Ployrix Gateway admin account from {}. If this was not you, contact another owner now.", p.ip)).await;
    Ok(HttpResponse::Ok()
        .cookie(session_cookie(&st, &token))
        .json(json!({"recovery_codes": codes, "csrf": csrf})))
}

async fn logout(req: HttpRequest, st: Shared) -> ApiResult<HttpResponse> {
    if let Some((u, s)) = session_of(&req, &st).await? {
        st.passkeys.forget(&s.id_hash);
        st.store.session_delete(&s.id_hash).await?;
        st.store
            .audit(
                &u.email,
                "logout",
                &u.email,
                json!({}),
                &client_ip(&req, &st.panel),
            )
            .await?;
    }
    Ok(HttpResponse::Ok()
        .cookie(cleared_cookie(&st))
        .json(json!({})))
}

/// The signed-in account, its permissions and the CSRF token the panel
/// sends with every change (readable only by same-origin pages).
/// `not_in_build` names the modules this build has no code for, with their
/// panel sections: the panel hides those from the first screen, also while
/// the gateway's module report is loading or cannot be read.
async fn me(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    use ployrix_gateway_config::ModuleId;
    let not_in_build: Vec<_> = ModuleId::ALL
        .into_iter()
        .filter(|m| !m.built())
        .map(|m| {
            let info = m.info();
            json!({"id": m, "title": info.title, "navigation": info.navigation})
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({
        "not_in_build": not_in_build,
        "user": a.user,
        "permissions": a.permissions,
        "csrf": a.session.as_ref().map(|s| s.csrf.clone()),
        "reauth_until": a.session.as_ref().map(|s| s.reauth_at + REAUTH_SECS),
        "recovery_codes_left": st.store.recovery_left(a.user.id).await?,
    })))
}

#[derive(Deserialize)]
struct Reauth {
    password: String,
}

async fn reauth(st: Shared, a: Actor, body: web::Json<Reauth>) -> ApiResult<HttpResponse> {
    let s = a
        .session
        .as_ref()
        .ok_or_else(|| ApiError::forbidden("sign in"))?;
    // Per account, apart from the sign-in keys: wrong passwords given in a
    // session do not block signing in.
    let key = format!("pw:{}", a.user.id);
    reserve(&st, &[&key]).await?;
    if st
        .store
        .check_password(&a.user.email, &body.password)
        .await?
        .is_none()
    {
        return Err(ApiError::new(401, "wrong password"));
    }
    clear(&st, &[&key]).await?;
    st.store.session_reauthenticated(&s.id_hash).await?;
    Ok(HttpResponse::Ok().json(json!({"reauth_until": now() + REAUTH_SECS})))
}

#[derive(Deserialize)]
struct ChangePassword {
    current: String,
    new: String,
}

/// Ends every session of the account and revokes its API tokens, then
/// signs this browser in again.
async fn change_password(
    req: HttpRequest,
    st: Shared,
    a: Actor,
    body: web::Json<ChangePassword>,
) -> ApiResult<HttpResponse> {
    a.session
        .as_ref()
        .ok_or_else(|| ApiError::forbidden("sign in"))?;
    // The same throttle as confirming the password.
    let key = format!("pw:{}", a.user.id);
    reserve(&st, &[&key]).await?;
    if st
        .store
        .check_password(&a.user.email, &body.current)
        .await?
        .is_none()
    {
        return Err(ApiError::new(401, "the current password is wrong"));
    }
    clear(&st, &[&key]).await?;
    if let Some(p) = crate::accounts::password_problem(&body.new, &a.user.email) {
        return Err(ApiError::bad(format!("password refused: {p}")));
    }
    refuse_breached(&st, &body.new, &a.user.email, &a.ip).await?;
    st.store.set_password(&a.user, &body.new).await?;
    let (token, csrf) = st
        .store
        .session_create(a.user.id, true, &a.ip, &user_agent(&req))
        .await?;
    st.store
        .audit(
            &a.user.email,
            "password.changed",
            &a.user.email,
            json!({}),
            &a.ip,
        )
        .await?;
    mail::notify(&st, &a.user, "Your password was changed", &format!("The password of your Ployrix Gateway admin account was changed from {}. Other sessions were signed out and the account's API tokens were revoked.", a.ip)).await;
    Ok(HttpResponse::Ok()
        .cookie(session_cookie(&st, &token))
        .json(json!({"csrf": csrf})))
}

async fn regenerate_codes(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    a.need_recent_auth()?;
    let codes = st.store.recovery_regenerate(a.user.id).await?;
    // Whoever else is signed in to the account got there with the factor
    // these codes replace (the old codes among them): only this session
    // stays.
    let ended = st
        .store
        .sessions_revoke(a.user.id, a.session.as_ref().map(|s| s.id_hash.as_str()))
        .await?;
    st.store
        .audit(
            &a.user.email,
            "mfa.recovery_codes",
            &a.user.email,
            json!({"other_sessions_ended": ended}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({"recovery_codes": codes})))
}

/// The account's own sessions: for the browser session only (an API token
/// neither lists nor ends the sign-ins of its account, whatever its scopes).
async fn sessions(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    let current = a.need_session()?.id_hash.clone();
    let list: Vec<_> = st
        .store
        .sessions_of(a.user.id)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                // A short handle for revoking; the full hash is not needed.
                "id": &s.id_hash[..16],
                "current": s.id_hash == current,
                "created_at": s.created_at,
                "last_seen": s.last_seen,
                "ip": s.ip,
                "user_agent": s.user_agent,
                "complete": s.mfa_passed,
            })
        })
        .collect();
    Ok(HttpResponse::Ok().json(list))
}

async fn revoke_session(st: Shared, a: Actor, id: web::Path<String>) -> ApiResult<HttpResponse> {
    a.need_session()?;
    let id = id.into_inner();
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::not_found());
    }
    let Some(s) = st
        .store
        .sessions_of(a.user.id)
        .await?
        .into_iter()
        .find(|s| s.id_hash.starts_with(&id))
    else {
        return Err(ApiError::not_found());
    };
    st.store.session_delete(&s.id_hash).await?;
    st.store
        .audit(
            &a.user.email,
            "session.revoked",
            &a.user.email,
            json!({"ip": s.ip}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({})))
}

async fn revoke_others(st: Shared, a: Actor) -> ApiResult<HttpResponse> {
    let keep = a.need_session()?.id_hash.as_str();
    let n = st.store.sessions_revoke(a.user.id, Some(keep)).await?;
    st.store
        .audit(
            &a.user.email,
            "session.revoked_all",
            &a.user.email,
            json!({"count": n}),
            &a.ip,
        )
        .await?;
    Ok(HttpResponse::Ok().json(json!({"revoked": n})))
}

#[derive(Deserialize)]
struct Forgot {
    email: String,
}

/// Always the same answer, at once: whether the account exists is not
/// told, neither by the body nor by the time it takes (the link is made
/// and mailed in the background). A link is mailed only when SMTP is set
/// up; it is built from the configured panel address.
///
/// Per account, whoever asks and from wherever: one link at a time. While
/// a link works (15 minutes, or until it is used) further requests for the
/// account make and mail nothing, so they can neither void the link in the
/// holder's mailbox nor fill the mailbox.
async fn forgot(req: HttpRequest, st: Shared, body: web::Json<Forgot>) -> ApiResult<HttpResponse> {
    let ip = client_ip(&req, &st.panel);
    // Every request counts: five per address, then growing waits, until
    // the address has asked for nothing for 15 minutes.
    reserve_rate(&st, &format!("forgot:{}", super::throttle_address(&ip))).await?;
    let email = given_email(&body.email)?.to_owned();
    let bg = st.clone();
    actix_web::rt::spawn(async move {
        if let Err(e) = mail_reset_link(&bg, &email, &ip).await {
            tracing::warn!(error = %e, "password reset mail not sent");
        }
    });
    Ok(HttpResponse::Accepted().json(json!({"message": "If the address belongs to an account and email is set up, a link is on its way."})))
}

async fn mail_reset_link(st: &Shared, email: &str, ip: &str) -> Result<(), String> {
    if !mail::configured(&st.store)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    let Some(u) = st
        .store
        .user_by_email(email)
        .await
        .map_err(|e| e.to_string())?
        // The terminal account has no password to reset.
        .filter(|u| !u.disabled && !crate::accounts::is_terminal_account(&u.email))
    else {
        return Ok(());
    };
    // One link per account at a time: while one works, nothing new is
    // made or mailed (the answer to the caller is the same either way).
    let Some(token) = st
        .store
        .reset_request(u.id)
        .await
        .map_err(|e| e.to_string())?
    else {
        tracing::debug!("a password reset link of this account still works; none sent");
        return Ok(());
    };
    let link = format!(
        "{}/#/reset?token={token}",
        st.panel.public_url.trim_end_matches('/')
    );
    let body = format!(
        "Someone (perhaps you) asked to reset the password of your Ployrix Gateway admin account from {ip}.\n\nOpen this link within 15 minutes to choose a new password:\n\n{link}\n\nYour two-factor authentication stays as it is: you will still need your code to sign in. If you did not ask for this, ignore this message."
    );
    st.store
        .audit(
            &u.email,
            "password.reset_requested",
            &u.email,
            json!({}),
            ip,
        )
        .await
        .map_err(|e| e.to_string())?;
    let sent = mail::send(&st.store, &u.email, "Reset your password", &body).await;
    if sent.is_err() {
        // A link nobody received does not stand in the way of the next.
        st.store
            .reset_withdraw(u.id)
            .await
            .map_err(|e| e.to_string())?;
    }
    sent
}

#[derive(Deserialize)]
struct Reset {
    token: String,
    password: String,
}

/// Sets the new password, ends all sessions and revokes the account's API
/// tokens; the second factor stays, so the next sign-in still needs it.
async fn reset(req: HttpRequest, st: Shared, body: web::Json<Reset>) -> ApiResult<HttpResponse> {
    let ip = client_ip(&req, &st.panel);
    let key = format!("reset:{}", super::throttle_address(&ip));
    reserve(&st, &[&key]).await?;
    if let Some(p) = crate::accounts::password_problem(&body.password, "") {
        return Err(ApiError::bad(format!("password refused: {p}")));
    }
    refuse_breached(&st, &body.password, "password-reset", &ip).await?;
    let Some(u) = st.store.reset_consume(body.token.trim()).await? else {
        return Err(ApiError::bad(
            "this link is invalid, used or expired; ask for a new one",
        ));
    };
    clear(&st, &[&key]).await?;
    st.store.set_password(&u, &body.password).await?;
    st.store
        .audit(&u.email, "password.reset", &u.email, json!({}), &ip)
        .await?;
    mail::notify(&st, &u, "Your password was reset", &format!("The password of your Ployrix Gateway admin account was reset from {ip}. All sessions were signed out and the account's API tokens were revoked.")).await;
    Ok(HttpResponse::Ok().json(json!({})))
}

/// Refuses a new password found in the breached-password corpus. If the
/// check cannot be made the password stands on the local rules, and that
/// is logged and audited rather than passed over.
pub(crate) async fn refuse_breached(
    st: &Shared,
    password: &str,
    actor: &str,
    ip: &str,
) -> ApiResult<()> {
    use crate::breached::Verdict;
    match st.breach.check(password).await {
        Verdict::Seen(n) => {
            st.store
                .audit(actor, "password.refused_breached", actor, json!({}), ip)
                .await?;
            Err(ApiError::bad(format!(
                "password refused: it appears {n} times in known data breaches; choose another"
            )))
        }
        Verdict::Unavailable(why) => {
            tracing::warn!(reason = %why, service = %st.breach.describe(),
                "breached-password check unavailable; the password was judged on the local rules only");
            st.store
                .audit(
                    actor,
                    "password.breach_check_unavailable",
                    actor,
                    json!({"reason": why}),
                    ip,
                )
                .await?;
            Ok(())
        }
        Verdict::Clean | Verdict::Off => Ok(()),
    }
}

/// After a password sign-in: looks the password up in the background (only
/// its hash leaves this function) and marks the account if it is found, so
/// the panel asks for a new one. The sign-in itself never waits for it.
fn flag_if_breached(st: &Shared, user: &User, password: &str, ip: &str) {
    if !st.breach.enabled() || user.password_breached {
        return;
    }
    let digest = crate::breached::Breach::digest(password);
    let (st, user, ip) = (st.clone(), user.clone(), ip.to_owned());
    actix_web::rt::spawn(async move {
        use crate::breached::Verdict;
        match st.breach.check_digest(&digest).await {
            Verdict::Seen(_) => {
                let marked = st.store.mark_password_breached(user.id).await;
                let audited = st
                    .store
                    .audit(
                        &user.email,
                        "password.found_breached",
                        &user.email,
                        json!({}),
                        &ip,
                    )
                    .await;
                if let Err(e) = marked.and(audited) {
                    tracing::warn!(error = %e, "could not record a breached password");
                }
            }
            Verdict::Unavailable(why) => {
                tracing::warn!(reason = %why, service = %st.breach.describe(),
                    "breached-password check at sign-in unavailable");
            }
            Verdict::Clean | Verdict::Off => {}
        }
    });
}
