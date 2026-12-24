# ADR-G0022: Sign-in with an LDAP directory

**Status:** accepted, 2026-12-23. Builds on ADR-G0011. Reference in `docs/CONFIGURATION.md`, section 11b.

## Context

Many companies keep their users in OpenLDAP or Active Directory and have no OpenID Connect provider in front of it. Traefik (with a plugin), NGINX (with a module) and Caddy (with a plugin) can ask the directory; the gateway could not.

## Decision

1. **HTTP Basic, checked by the directory.** `middlewares.ldap` asks the browser for a name and a password and signs in to the directory with them. There is no login page and no session: a page of our own would need both, and a site that wants them has `oidc` or `forward_auth`.
2. **A client of our own.** The gateway needs three operations of LDAP (bind, search, StartTLS) and a small part of BER. That is about 600 lines without `unsafe`, with fixed bounds, over the outbound connections and the TLS set-up it already has. The usual crate brings its own TLS choices, a parser generator and an actor for each connection.
3. **Three ways to find the user.** Look the entry up with an account and bind as it; bind as a DN made from the name; bind with a login (`{user}@corp`) and look the entry up afterwards. In the last one the password is tried on the entry as well: in Active Directory the login and `sAMAccountName` are separate attributes, and one user can have the login that is another's account name.
4. **Encrypted unless somebody says otherwise**, and even then only to private addresses. The certificate is always checked.
5. **Private addresses are allowed without a setting.** The other providers need `allow_private_addresses`, because their servers are on the internet. A directory hardly ever is, so the setting would be on everywhere. Only owners can add a directory.
6. **The login guard always runs.** Every request is a chance to guess a password of the company. The guard's defaults hold when nobody sets one, and `disabled` does not remove it.
7. **Answers are remembered briefly.** A page is dozens of requests and each carries the password. A right one is remembered for `cache_seconds` (60), a wrong one for 10 seconds, and equal questions at the same time are one. This also keeps a page with one wrong password from using up the directory's lockout.
8. **No directory, no entry.** When no server answers, the route answers 503.

## Security

- What was typed is put into a filter or a name as a value in the protocol's own form, not into text that is parsed again.
- An empty password is an anonymous bind, to which a directory says yes. It is refused before anything is sent, and so is an entry without a name.
- An unknown name costs the same steps as a wrong password: a bind to an entry that does not exist.
- Passwords are not logged. What is remembered is an HMAC-SHA256 with a random key of the process.
- After the server agrees to StartTLS, anything it sent before the handshake ends the connection.

## Limits

- A changed password or a disabled account works for up to `cache_seconds` more.
- Groups by short name (`ops`) match any group of that name in the directory. Where other people can make groups, write the whole entry.
- Not read: referrals, more than 1,000 groups, ranges of large attributes, the primary group of Active Directory.
- No SASL and no client certificate towards the directory.
- Tried by hand against OpenLDAP. Active Directory was not available.

## Consequences

- No new dependency.
- `jwt_subjects` of a consumer can name directory users, so quotas and limits work as with tokens.
