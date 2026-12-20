//! Further gateway nodes this panel feeds (ADR G0010, G0013): the panel
//! stays the single writer and pushes each applied version, whole, to
//! every node's admin API after the primary gateway took it, one node at a
//! time (rolling, stopping at the first failure). Rollouts are sequential,
//! not atomic: a stop midway leaves later nodes on their version, shown as
//! drift and repaired by [`reconcile`].
//!
//! Every push carries the version id as a monotonic sequence and the
//! SHA-256 of the body: a node refuses an older sequence (a delayed push or
//! a second writer) and a body that does not match. Drift is a node whose
//! reported digest (or, for older gateways, revision) is not the running
//! version's.
//!
//! Two kinds of node:
//! - `local`: loopback or a Unix socket, with a bearer token read from a
//!   file on this host; added and removed only on this host
//!   (`ployrix-gateway-admin node add|remove`), so no panel user can make
//!   the panel read a file of their choosing.
//! - `remote`: another server, over mutual TLS 1.3 with the panel's node
//!   CA ([`crate::pki`]); enrolled with a single-use invite, its token
//!   sealed in the database. Removing it revokes its certificate at once.
//!
//! Healthy nodes keep serving their last valid configuration (saved in
//! their state directory) while the panel is down or unreachable.
//!
//! Static site releases (`--sites-dir`) a version serves are copied to a
//! node before the version is pushed: the node must run with
//! `--content-dir` at the same path; the panel compares the release's
//! content digest with what the node committed and uploads the manifest,
//! the missing files (each checked by the node against its SHA-256) and a
//! commit. A failure stops the step before `PUT /config`, so the node keeps
//! its previous version; the node itself also refuses a document whose
//! roots in its content folder are not committed releases. Local nodes
//! without a content folder read the sites folder directly.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::gateway::{Endpoint, GatewayApi};
use crate::store::{Result, Store, StoreError};

/// Most nodes one panel feeds.
pub const MAX_NODES: i64 = 64;
/// How long a node may take to answer its status before a rollout gives up
/// on it (a dead node must not hold the apply lock for long).
pub const ANSWER_WITHIN: Duration = Duration::from_secs(3);
/// How often the panel checks nodes and pushes the running version to
/// those that drifted.
pub const RECONCILE_EVERY: Duration = Duration::from_secs(30);
/// Attempts per node and rollout when the node cannot be reached (a
/// refused document is not retried).
pub const ATTEMPTS: u32 = 2;
/// Wait between those attempts.
pub const RETRY_AFTER: Duration = Duration::from_secs(1);
/// Files of a release sent to one node at once.
pub const CONTENT_UPLOADS: usize = 4;
/// Longest wait before the scheduled reconcile tries a failing node again
/// (doubling from [`RECONCILE_EVERY`]).
pub const MAX_BACKOFF: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub name: String,
    pub address: String,
    /// `local` or `remote`.
    pub kind: String,
    #[serde(skip)]
    pub token_file: String,
    #[serde(skip)]
    pub token_sealed: Option<String>,
    #[serde(skip)]
    pub cert_serial: Option<String>,
    #[serde(skip)]
    pub prev_serial: Option<String>,
    /// When the node's management certificate expires (remote nodes).
    pub cert_not_after: Option<i64>,
    pub added_at: i64,
}

impl Node {
    pub fn remote(&self) -> bool {
        self.kind == "remote"
    }
}

/// What the nodes should run: the running version.
#[derive(Debug, Clone)]
pub struct Want {
    pub body: Vec<u8>,
    pub revision: String,
    pub sequence: i64,
    pub digest: String,
    /// Parts of the stored version that `body` lacks because this build
    /// has no module for them.
    pub left_out: Vec<ployrix_gateway_config::modules::ModuleUse>,
}

impl Want {
    pub fn new(body: Vec<u8>, id: i64) -> Self {
        Self {
            digest: digest(&body),
            body,
            revision: format!("admin-{id}"),
            sequence: id,
            left_out: Vec::new(),
        }
    }
}

/// `sha256:<hex>` of a document as sent (the gateway's `X-Config-Digest`).
pub fn digest(body: &[u8]) -> String {
    format!(
        "sha256:{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, body))
    )
}

/// What one node runs, as its admin API says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NodeState {
    pub name: String,
    pub address: String,
    pub kind: String,
    pub reachable: bool,
    pub generation: Option<u64>,
    pub revision: Option<String>,
    pub sequence: Option<u64>,
    pub node_id: Option<String>,
    pub ready: Option<bool>,
    /// Runs the panel's running version.
    pub in_sync: bool,
    pub error: Option<String>,
    /// Remote nodes: when the management certificate expires.
    pub cert_not_after: Option<i64>,
    /// Problems to act on (certificate expiring, retries waiting).
    pub warnings: Vec<String>,
    /// Static site releases the running version needs on this node; absent
    /// when it serves none from the sites folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentState>,
}

/// Whether a node holds the releases a version serves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ContentState {
    /// Releases (`site/id`) the version serves from the sites folder.
    pub needed: usize,
    /// Of those, committed on the node with the panel's content digest.
    pub present: usize,
    /// `site/id` of the others.
    pub missing: Vec<String>,
    /// The node reads the panel's sites folder itself (a local node
    /// without a content folder).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// Why content cannot be sent to the node (no content folder, or one
    /// at another path).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// One node's part in a rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub name: String,
    /// `applied`, `in_sync`, `failed`, `not_tried`, `waiting` (failing
    /// node in backoff, scheduled reconcile only) or `held` (nothing is
    /// sent while the running version has parts this build lacks).
    pub outcome: &'static str,
    pub error: Option<String>,
    /// Attempts made in this rollout.
    #[serde(skip_serializing_if = "is_zero")]
    pub attempts: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Letters, digits, `-` and `_`, 1–63 characters.
pub fn check_name(n: &str) -> std::result::Result<(), String> {
    if n.is_empty()
        || n.len() > 63
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{n:?}: a node name is 1-63 letters, digits, '-' or '_'"
        ));
    }
    Ok(())
}

/// The admin API client for a local node; refuses addresses off this host.
pub fn local_api(n: &Node) -> std::result::Result<GatewayApi, String> {
    let addr = Endpoint::parse(&n.address)?;
    GatewayApi::new(addr, PathBuf::from(&n.token_file))
        .map_err(|e| e.replace("--gateway-admin ", &format!("node {}: ", n.name)))
}

/// The admin API client for any node: remote nodes over mutual TLS,
/// accepting only the certificates the panel issued to this node last.
pub async fn api(store: &Store, n: &Node) -> std::result::Result<GatewayApi, String> {
    if !n.remote() {
        return local_api(n);
    }
    let sealed = n
        .token_sealed
        .as_deref()
        .ok_or("the node was never enrolled")?;
    let token = store
        .open_sealed("node-token", &n.name, sealed)
        .map_err(|e| e.to_string())
        .and_then(|t| String::from_utf8(t).map_err(|_| "damaged token".to_owned()))?;
    let serials: Vec<String> = n
        .cert_serial
        .iter()
        .chain(n.prev_serial.iter())
        .cloned()
        .collect();
    if serials.is_empty() {
        return Err("the node's certificate was revoked; enroll it again".into());
    }
    let id = store.panel_identity().await.map_err(|e| e.to_string())?;
    let tls = crate::pki::client_config(&id, serials)?;
    GatewayApi::remote(&n.address, crate::pki::node_dns(&n.name), tls, token)
}

type NodeRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    i64,
);

/// Why a node refused a version: its headline and the reasons it gave (a
/// listener it cannot bind, a missing file), so the operator need not read
/// the node's log. At most three reasons, each cut short and without
/// control characters: the text comes from the node.
fn refusal(v: &serde_json::Value, status: http::StatusCode) -> String {
    let why = v["error"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("answered {status}"));
    let reasons: Vec<String> = v["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let m = e["message"].as_str()?;
            let line = match e["path"].as_str() {
                Some(p) if !p.is_empty() => format!("{p}: {m}"),
                _ => m.to_owned(),
            };
            Some(line.chars().filter(|c| !c.is_control()).take(300).collect())
        })
        .take(3)
        .collect();
    if reasons.is_empty() {
        why
    } else {
        format!("{why} ({})", reasons.join("; "))
    }
}

fn node_of(r: NodeRow) -> Node {
    Node {
        name: r.0,
        address: r.1,
        kind: r.2,
        token_file: r.3,
        token_sealed: r.4,
        cert_serial: r.5,
        prev_serial: r.6,
        cert_not_after: r.7,
        added_at: r.8,
    }
}

/// A pending enrollment invite (its secret is never listed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invite {
    pub name: String,
    pub address: String,
    pub expires_at: i64,
    pub created_by: String,
}

/// What an enrollment or renewal gives the node (public material only; the
/// node derives its token and renewal secret itself).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Granted {
    pub name: String,
    pub ca_pem: String,
    pub cert_pem: String,
    pub not_after: i64,
    /// HMAC over the answer with the invite (or renewal) secret.
    pub proof: String,
}

/// The parts both sides MAC for an answer.
pub fn granted_parts<'a>(nonce: &'a str, g: &'a Granted) -> [&'a [u8]; 5] {
    [
        b"granted",
        nonce.as_bytes(),
        g.name.as_bytes(),
        g.ca_pem.as_bytes(),
        g.cert_pem.as_bytes(),
    ]
}

/// The parts both sides MAC for a request (`purpose`: enroll or renew).
pub fn request_parts<'a>(
    purpose: &'a str,
    name: &'a str,
    nonce: &'a str,
    csr: &'a str,
) -> [&'a [u8]; 4] {
    [
        purpose.as_bytes(),
        name.as_bytes(),
        nonce.as_bytes(),
        csr.as_bytes(),
    ]
}

/// Why an enrollment or renewal was refused; the message is safe to show
/// to the caller (it never says which check failed beyond "invalid").
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    #[error("no valid invite or renewal for this node (expired, used, or wrong proof)")]
    Denied,
    #[error("{0}")]
    Bad(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for EnrollError {
    fn from(e: sqlx::Error) -> Self {
        Self::Store(e.into())
    }
}

async fn revoke(tx: &mut sqlx::SqliteConnection, serial: &str, name: &str) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO node_revoked (serial, name, revoked_at) VALUES (?, ?, ?)")
        .bind(serial)
        .bind(name)
        .bind(crate::store::now())
        .execute(&mut *tx)
        .await?;
    Ok(())
}

async fn room_for(tx: &mut sqlx::SqliteConnection, name: &str) -> Result<bool> {
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM gateway_nodes WHERE name = ?")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_some() {
        return Ok(true);
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_nodes")
        .fetch_one(&mut *tx)
        .await?;
    Ok(n < MAX_NODES)
}

impl Store {
    pub async fn nodes(&self) -> Result<Vec<Node>> {
        let rows: Vec<NodeRow> = sqlx::query_as(
            "SELECT name, address, kind, token_file, token_sealed, cert_serial, prev_serial, cert_not_after, added_at FROM gateway_nodes ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(node_of).collect())
    }

    pub async fn node(&self, name: &str) -> Result<Option<Node>> {
        let row: Option<NodeRow> = sqlx::query_as(
            "SELECT name, address, kind, token_file, token_sealed, cert_serial, prev_serial, cert_not_after, added_at FROM gateway_nodes WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(node_of))
    }

    /// Adds or replaces a local node; `false` when [`MAX_NODES`] are kept
    /// and this one is new, or a remote node has this name.
    pub async fn put_node(&self, name: &str, address: &str, token_file: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !room_for(&mut tx, name).await? {
            return Ok(false);
        }
        let r = sqlx::query(
            "INSERT INTO gateway_nodes (name, address, token_file, added_at, kind) VALUES (?, ?, ?, ?, 'local')
             ON CONFLICT(name) DO UPDATE SET address = excluded.address, token_file = excluded.token_file
             WHERE gateway_nodes.kind = 'local'",
        )
        .bind(name)
        .bind(address)
        .bind(token_file)
        .bind(crate::store::now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(r.rows_affected() > 0)
    }

    /// Removes a node; a remote node's certificates are recorded as
    /// revoked (the panel no longer accepts them) and its invite withdrawn.
    pub async fn delete_node(&self, name: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let serials: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT cert_serial, prev_serial FROM gateway_nodes WHERE name = ?")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        for s in serials
            .into_iter()
            .flat_map(|(a, b)| a.into_iter().chain(b))
        {
            revoke(&mut tx, &s, name).await?;
        }
        let r = sqlx::query("DELETE FROM gateway_nodes WHERE name = ?")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        let i = sqlx::query("DELETE FROM node_invites WHERE name = ?")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(r.rows_affected() + i.rows_affected() > 0)
    }

    /// Creates (or replaces) the invite for a remote node at `address`;
    /// returns the code to give the node's operator, shown once.
    pub async fn invite_node(
        &self,
        name: &str,
        address: &str,
        by: &str,
    ) -> std::result::Result<(String, i64), EnrollError> {
        crate::pki::check_remote_name(name).map_err(EnrollError::Bad)?;
        crate::gateway::split_host_port(address).map_err(EnrollError::Bad)?;
        if let Some(n) = self.node(name).await?
            && !n.remote()
        {
            return Err(EnrollError::Bad(format!(
                "{name} is a local node; remove it first"
            )));
        }
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|_| EnrollError::Bad("no randomness".into()))?;
        let sealed = self.seal("node-invite", name, &secret)?;
        let expires = crate::store::now() + crate::pki::INVITE_SECONDS;
        let mut tx = self.pool.begin().await?;
        if !room_for(&mut tx, name).await? {
            return Err(EnrollError::Bad(format!(
                "at most {MAX_NODES} nodes; remove one first"
            )));
        }
        sqlx::query(
            "INSERT INTO node_invites (name, address, secret_sealed, expires_at, attempts, created_by, created_at)
             VALUES (?, ?, ?, ?, 0, ?, ?)
             ON CONFLICT(name) DO UPDATE SET address = excluded.address, secret_sealed = excluded.secret_sealed,
               expires_at = excluded.expires_at, attempts = 0, created_by = excluded.created_by, created_at = excluded.created_at",
        )
        .bind(name)
        .bind(address)
        .bind(&sealed)
        .bind(expires)
        .bind(by)
        .bind(crate::store::now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((crate::pki::invite_code(name, &secret), expires))
    }

    /// Withdraws every node enrollment invite (each is a way to join a
    /// node); answers how many.
    pub async fn invites_withdraw_all(&self) -> Result<u64> {
        let r = sqlx::query("DELETE FROM node_invites")
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected())
    }

    pub async fn invites(&self) -> Result<Vec<Invite>> {
        let rows: Vec<(String, String, i64, String)> = sqlx::query_as(
            "SELECT name, address, expires_at, created_by FROM node_invites WHERE expires_at > ? ORDER BY name",
        )
        .bind(crate::store::now())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(name, address, expires_at, created_by)| Invite {
                name,
                address,
                expires_at,
                created_by,
            })
            .collect())
    }

    /// Enrolls a node: checks the invite's proof, signs the node's request,
    /// stores the node with its derived token and withdraws the invite (all
    /// in one transaction). The invite is used up by the enrollment it
    /// grants and by nothing else: a wrong proof is refused and leaves it
    /// as it was, so knowing a node's name is not enough to take its
    /// invite away (the secret is 256 random bits, and wrong proofs are
    /// counted against the address that sends them).
    pub async fn enroll_node(
        &self,
        name: &str,
        nonce: &str,
        csr: &str,
        proof: &str,
    ) -> std::result::Result<Granted, EnrollError> {
        check_nonce(nonce)?;
        // Made (at first use) before the transaction: it writes too.
        let ca = self.node_ca().await?;
        let mut tx = self.pool.begin().await?;
        let row: Option<(String, String, i64)> = sqlx::query_as(
            "SELECT address, secret_sealed, expires_at FROM node_invites WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((address, sealed, expires)) = row else {
            return Err(EnrollError::Denied);
        };
        if expires <= crate::store::now() {
            sqlx::query("DELETE FROM node_invites WHERE name = ?")
                .bind(name)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(EnrollError::Denied);
        }
        let secret = self.open_sealed("node-invite", name, &sealed)?;
        if !crate::pki::mac_ok(&secret, &request_parts("enroll", name, nonce, csr), proof) {
            return Err(EnrollError::Denied);
        }
        let issued = ca.issue_node(name, csr).map_err(EnrollError::Bad)?;
        let (token, renew) = crate::pki::derive(&secret, nonce);
        let token_sealed = self.seal("node-token", name, token.as_bytes())?;
        let renew_sealed = self.seal("node-renew", name, &renew)?;
        let old: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT cert_serial, prev_serial FROM gateway_nodes WHERE name = ?")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        for s in old.into_iter().flat_map(|(a, b)| a.into_iter().chain(b)) {
            revoke(&mut tx, &s, name).await?;
        }
        sqlx::query(
            "INSERT INTO gateway_nodes (name, address, kind, token_file, token_sealed, renew_sealed, cert_serial, prev_serial, cert_not_after, added_at)
             VALUES (?, ?, 'remote', '', ?, ?, ?, NULL, ?, ?)
             ON CONFLICT(name) DO UPDATE SET address = excluded.address, kind = 'remote', token_file = '',
               token_sealed = excluded.token_sealed, renew_sealed = excluded.renew_sealed,
               cert_serial = excluded.cert_serial, prev_serial = NULL, cert_not_after = excluded.cert_not_after,
               renew_nonces = ''",
        )
        .bind(name)
        .bind(&address)
        .bind(&token_sealed)
        .bind(&renew_sealed)
        .bind(&issued.serial)
        .bind(issued.not_after)
        .bind(crate::store::now())
        .execute(&mut *tx)
        .await?;
        // The invite that was read above, and only once: of two requests
        // that proved it together, one enrolls.
        let used = sqlx::query("DELETE FROM node_invites WHERE name = ? AND secret_sealed = ?")
            .bind(name)
            .bind(&sealed)
            .execute(&mut *tx)
            .await?;
        if used.rows_affected() != 1 {
            return Err(EnrollError::Denied);
        }
        tx.commit().await?;
        Ok(grant(name, nonce, ca.cert_pem, issued, &secret))
    }

    /// Renews an enrolled node's certificate for a new key: the request is
    /// proved with the node's renewal secret. The previous certificate stays
    /// accepted until the next renewal (the node installs the new one).
    ///
    /// A request is good once: its nonce is remembered with the node, and a
    /// request that carries a remembered nonce is refused. A recorded
    /// renewal sent again would otherwise issue a certificate for the old
    /// key and, sent twice, revoke the one the node serves.
    pub async fn renew_node(
        &self,
        name: &str,
        nonce: &str,
        csr: &str,
        proof: &str,
    ) -> std::result::Result<Granted, EnrollError> {
        check_nonce(nonce)?;
        let row: Option<(Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT renew_sealed, cert_serial, kind FROM gateway_nodes WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        let Some((Some(sealed), Some(_), kind)) = row else {
            return Err(EnrollError::Denied);
        };
        if kind != "remote" {
            return Err(EnrollError::Denied);
        }
        let secret = self.open_sealed("node-renew", name, &sealed)?;
        if !crate::pki::mac_ok(&secret, &request_parts("renew", name, nonce, csr), proof) {
            return Err(EnrollError::Denied);
        }
        let ca = self.node_ca().await?;
        let issued = ca.issue_node(name, csr).map_err(EnrollError::Bad)?;
        let mut tx = self.pool.begin().await?;
        let before: Option<(Option<String>, String)> =
            sqlx::query_as("SELECT prev_serial, renew_nonces FROM gateway_nodes WHERE name = ?")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((prev, seen)) = before else {
            return Err(EnrollError::Denied);
        };
        if seen.lines().any(|n| n == nonce) {
            return Err(EnrollError::Denied);
        }
        if seen.lines().count() >= MAX_RENEWALS {
            return Err(EnrollError::Bad(format!(
                "this node renewed {MAX_RENEWALS} times since it enrolled; enroll it again with a new invite"
            )));
        }
        if let Some(s) = prev {
            revoke(&mut tx, &s, name).await?;
        }
        // Only a node that still holds a current certificate moves on (a
        // node removed meanwhile cannot renew), and only from the list of
        // nonces read above: of two requests with one nonce, one renews.
        let r = sqlx::query(
            "UPDATE gateway_nodes SET prev_serial = cert_serial, cert_serial = ?, cert_not_after = ?, renew_nonces = ?
             WHERE name = ? AND kind = 'remote' AND cert_serial IS NOT NULL AND renew_nonces = ?",
        )
        .bind(&issued.serial)
        .bind(issued.not_after)
        .bind(format!("{seen}{nonce}\n"))
        .bind(name)
        .bind(&seen)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() == 0 {
            return Err(EnrollError::Denied);
        }
        tx.commit().await?;
        Ok(grant(name, nonce, ca.cert_pem, issued, &secret))
    }
}

/// Renewals a node may make between two enrollments (a certificate lives
/// 90 days and is renewed in its last 30: decades of them).
const MAX_RENEWALS: usize = 512;

fn check_nonce(nonce: &str) -> std::result::Result<(), EnrollError> {
    if nonce.len() < 22
        || nonce.len() > 64
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(EnrollError::Bad(
            "the nonce must be 22-64 URL-safe characters".into(),
        ));
    }
    Ok(())
}

fn grant(
    name: &str,
    nonce: &str,
    ca_pem: String,
    issued: crate::pki::Issued,
    secret: &[u8],
) -> Granted {
    let mut g = Granted {
        name: name.to_owned(),
        ca_pem,
        cert_pem: issued.cert_pem,
        not_after: issued.not_after,
        proof: String::new(),
    };
    g.proof = hex::encode(crate::pki::mac(secret, &granted_parts(nonce, &g)));
    g
}

/// The node's status against `want`.
pub async fn state(store: &Store, n: &Node, want: Option<&Want>) -> NodeState {
    let mut s = NodeState {
        name: n.name.clone(),
        address: n.address.clone(),
        kind: n.kind.clone(),
        cert_not_after: n.cert_not_after,
        ..NodeState::default()
    };
    if let Some(t) = n.cert_not_after {
        let days = (t - crate::store::now()) / 86_400;
        if t <= crate::store::now() {
            s.warnings
                .push("its management certificate expired; enroll it again".into());
        } else if days < crate::pki::RENEW_WITHIN_DAYS {
            s.warnings.push(format!(
                "its management certificate expires in {days} days; run `ployrix-gateway-admin node renew` on it"
            ));
        }
    }
    let gw = match api(store, n).await {
        Ok(g) => g,
        Err(e) => {
            s.error = Some(e);
            return s;
        }
    };
    match gw.get("/status").await {
        Ok(a) if a.status.is_success() => {
            let v = a.json();
            if let Some(w) = want {
                s.content = content_state(store, n, &gw, w, v["content_dir"].as_str()).await;
            }
            s.reachable = true;
            s.generation = v["generation"].as_u64();
            s.revision = v["revision"].as_str().map(str::to_owned);
            s.sequence = v["sequence"].as_u64();
            s.node_id = v["node_id"].as_str().map(str::to_owned);
            s.in_sync = want.is_some_and(|w| match v["config_digest"].as_str() {
                Some(d) => d == w.digest,
                None => s.revision.as_deref() == Some(w.revision.as_str()),
            }) && s
                .content
                .as_ref()
                .is_none_or(|c| c.missing.is_empty() && c.problem.is_none());
        }
        Ok(a) => s.error = Some(format!("status answered {}", a.status)),
        Err(e) => s.error = Some(e),
    }
    if s.reachable {
        s.ready = gw.get("/readyz").await.ok().map(|a| a.status.is_success());
    }
    s
}

/// A push that failed; `retry` when another attempt may succeed (the node
/// could not be reached), not when it refused the document.
struct PushError {
    message: String,
    retry: bool,
}

/// Pushes a whole document to one node, conditional on the generation it
/// runs, then checks that the node reports its digest.
async fn push(store: &Store, n: &Node, want: &Want) -> std::result::Result<(), PushError> {
    let unreachable = |message: String| PushError {
        message,
        retry: true,
    };
    let gw = api(store, n).await.map_err(|message| PushError {
        message,
        retry: false,
    })?;
    send_content(store, n, &gw, want).await?;
    let expected = crate::versions::generation(&gw)
        .await
        .map_err(|e| unreachable(e.to_string()))?;
    let headers = [
        ("x-expected-generation", expected.to_string()),
        ("x-config-sequence", want.sequence.to_string()),
        ("x-config-digest", want.digest.clone()),
    ];
    let a = gw
        .call_with(
            http::Method::PUT,
            "/config",
            Some(want.body.clone()),
            &headers,
        )
        .await
        .map_err(unreachable)?;
    if !a.status.is_success() {
        let v = a.json();
        let why = refusal(&v, a.status);
        return Err(PushError {
            // A 409 on the generation (someone applied in between) may pass
            // on the next read; an older sequence never will.
            retry: a.status == http::StatusCode::CONFLICT && !why.contains("sequence"),
            message: format!("refused: {why}"),
        });
    }
    let s = state(store, n, Some(want)).await;
    if !s.in_sync {
        return Err(PushError {
            message: format!(
                "reports revision {} after the push",
                s.revision.as_deref().unwrap_or("none")
            ),
            retry: false,
        });
    }
    Ok(())
}

/// The releases of the sites folder `want` serves.
fn needed(store: &Store, want: &Want) -> Vec<(String, String)> {
    let Some(sites) = store.sites() else {
        return Vec::new();
    };
    serde_json::from_slice::<serde_json::Value>(&want.body)
        .map(|doc| sites.needed_releases(&doc))
        .unwrap_or_default()
}

/// Whether the node can take content: `Ok(true)` it has the panel's
/// content folder, `Ok(false)` a local node reading the sites folder.
fn content_target(
    store: &Store,
    n: &Node,
    node_dir: Option<&str>,
) -> std::result::Result<bool, String> {
    let Some(sites) = store.sites() else {
        return Ok(false);
    };
    let ours = sites.dir().display().to_string();
    match node_dir {
        None if !n.remote() => Ok(false),
        None => Err(format!(
            "the node has no content folder; start its gateway with --content-dir {ours}"
        )),
        Some(d) if d != ours => Err(format!(
            "the node's content folder {d} is not the panel's sites folder {ours}; give the node --content-dir {ours} (roots are the same paths on every node)"
        )),
        Some(_) => Ok(true),
    }
}

/// What the node committed: `site/id` → content digest.
async fn node_content(gw: &GatewayApi) -> std::result::Result<HashMap<String, String>, String> {
    let a = gw.get("/content").await?;
    if !a.status.is_success() {
        return Err(format!("content list: {}", refusal(&a.json(), a.status)));
    }
    Ok(a.json()["releases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            Some((
                format!("{}/{}", r["site"].as_str()?, r["release"].as_str()?),
                r["digest"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

/// The node's content against what `want` needs (`None`: nothing needed).
async fn content_state(
    store: &Store,
    n: &Node,
    gw: &GatewayApi,
    want: &Want,
    node_dir: Option<&str>,
) -> Option<ContentState> {
    let needed = needed(store, want);
    if needed.is_empty() {
        return None;
    }
    let names: Vec<String> = needed.iter().map(|(s, i)| format!("{s}/{i}")).collect();
    let mut c = ContentState {
        needed: needed.len(),
        ..ContentState::default()
    };
    match content_target(store, n, node_dir) {
        Ok(false) => {
            c.shared = true;
            c.present = needed.len();
        }
        Err(e) => {
            c.problem = Some(e);
            c.missing = names;
        }
        Ok(true) => match node_content(gw).await {
            Err(e) => {
                c.problem = Some(e);
                c.missing = names;
            }
            Ok(have) => {
                let sites = store.sites()?;
                for ((site, id), name) in needed.iter().zip(names) {
                    let ours = sites.stamped_digest(site, id);
                    if ours.is_some() && have.get(&name) == ours.as_ref() {
                        c.present += 1;
                    } else {
                        c.missing.push(name);
                    }
                }
            }
        },
    }
    Some(c)
}

/// A file path in a URL: unreserved characters and `/` kept, the rest
/// escaped.
fn url_path(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Sends the releases `want` serves that the node lacks (or holds with
/// another digest): manifest, missing files, commit.
async fn send_content(
    store: &Store,
    n: &Node,
    gw: &GatewayApi,
    want: &Want,
) -> std::result::Result<(), PushError> {
    let needed = needed(store, want);
    let Some(sites) = store.sites().filter(|_| !needed.is_empty()) else {
        return Ok(());
    };
    let refused = |message: String| PushError {
        message: format!("content: {message}"),
        retry: false,
    };
    let unreachable = |message: String| PushError {
        message: format!("content: {message}"),
        retry: true,
    };
    let status = gw.get("/status").await.map_err(unreachable)?;
    let node_dir = status.json()["content_dir"].as_str().map(str::to_owned);
    if !content_target(store, n, node_dir.as_deref()).map_err(refused)? {
        return Ok(());
    }
    let have = node_content(gw).await.map_err(unreachable)?;
    for (site, id) in needed {
        let name = format!("{site}/{id}");
        let fail = |message: String, retry: bool| PushError {
            message: format!("content {name}: {message}"),
            retry,
        };
        let m = sites
            .manifest(&site, &id)
            .await
            .map_err(|e| fail(e.to_string(), false))?;
        if have.get(&name) == Some(&m.digest) {
            continue;
        }
        upload_release(sites, gw, &site, &id, &m)
            .await
            .map_err(|(message, retry)| fail(message, retry))?;
        tracing::info!(node = %n.name, release = %name, digest = %m.digest, "content sent to the node");
    }
    Ok(())
}

/// Copies one release of `sites` to the gateway behind `gw` (manifest,
/// the files it lacks, commit), whatever its content folder's path.
pub async fn send_release(
    sites: &crate::sites::Sites,
    gw: &GatewayApi,
    site: &str,
    id: &str,
) -> std::result::Result<(), String> {
    let m = sites.manifest(site, id).await.map_err(|e| e.to_string())?;
    upload_release(sites, gw, site, id, &m)
        .await
        .map_err(|(e, _)| e)
}

/// One release to one node; the error says whether to retry.
async fn upload_release(
    sites: &crate::sites::Sites,
    gw: &GatewayApi,
    site: &str,
    id: &str,
    m: &crate::sites::Manifest,
) -> std::result::Result<(), (String, bool)> {
    use futures::StreamExt as _;
    let net = |e: String| (e, true);
    let a = gw
        .call_with(
            http::Method::PUT,
            &format!("/content/{site}/{id}"),
            Some(m.text.clone()),
            &[("x-content-digest", m.digest.clone())],
        )
        .await
        .map_err(net)?;
    if !a.status.is_success() {
        return Err((refusal(&a.json(), a.status), false));
    }
    let v = a.json();
    if v["committed"] == true {
        return Ok(());
    }
    let sizes: HashMap<&str, u64> = m.files.iter().map(|(p, s)| (p.as_str(), *s)).collect();
    let wanted: Vec<(String, u64)> = v["needed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let p = p.as_str()?;
            Some((p.to_owned(), *sizes.get(p)?))
        })
        .collect();
    let mut uploads = futures::stream::iter(wanted.into_iter().map(|(path, size)| async move {
        let file = sites
            .open_file(site, id, &path)
            .map_err(|e| (e.to_string(), false))?;
        let a = gw
            .put_file(
                &format!("/content/{site}/{id}/files/{}", url_path(&path)),
                tokio::fs::File::from_std(file),
                size,
                &[],
            )
            .await
            .map_err(net)?;
        if a.status.is_success() {
            Ok(())
        } else {
            Err((format!("{path}: {}", refusal(&a.json(), a.status)), false))
        }
    }))
    .buffer_unordered(CONTENT_UPLOADS);
    while let Some(r) = uploads.next().await {
        r?;
    }
    let a = gw
        .call(
            http::Method::POST,
            &format!("/content/{site}/{id}/commit"),
            None,
        )
        .await
        .map_err(net)?;
    if !a.status.is_success() {
        return Err((format!("commit: {}", refusal(&a.json(), a.status)), false));
    }
    Ok(())
}

/// Removes deleted releases from the nodes that hold them (best effort):
/// one line per node and release, for the audit and the answer.
pub async fn prune_content(store: &Store, releases: &[(String, String)]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if releases.is_empty() {
        return out;
    }
    let Ok(nodes) = store.nodes().await else {
        return out;
    };
    for n in nodes {
        let gw = match api(store, &n).await {
            Ok(g) => g,
            Err(e) => {
                out.push(serde_json::json!({"node": n.name, "outcome": "failed", "error": e}));
                continue;
            }
        };
        let dir = match tokio::time::timeout(ANSWER_WITHIN, gw.get("/status")).await {
            Ok(Ok(a)) if a.status.is_success() => {
                a.json()["content_dir"].as_str().map(str::to_owned)
            }
            Ok(Ok(a)) => {
                out.push(serde_json::json!({"node": n.name, "outcome": "failed", "error": format!("status answered {}", a.status)}));
                continue;
            }
            Ok(Err(e)) => {
                out.push(serde_json::json!({"node": n.name, "outcome": "failed", "error": e}));
                continue;
            }
            Err(_) => {
                out.push(
                    serde_json::json!({"node": n.name, "outcome": "failed", "error": "no answer"}),
                );
                continue;
            }
        };
        if !matches!(content_target(store, &n, dir.as_deref()), Ok(true)) {
            continue;
        }
        for (site, id) in releases {
            let r = gw
                .call(http::Method::DELETE, &format!("/content/{site}/{id}"), None)
                .await;
            let (outcome, error) = match r {
                Ok(a) if a.status.is_success() => ("deleted", None),
                Ok(a) if a.status == http::StatusCode::NOT_FOUND => continue,
                Ok(a) if a.status == http::StatusCode::CONFLICT => {
                    ("in_use", Some(refusal(&a.json(), a.status)))
                }
                Ok(a) => ("failed", Some(refusal(&a.json(), a.status))),
                Err(e) => ("failed", Some(e)),
            };
            out.push(serde_json::json!({"node": n.name, "release": format!("{site}/{id}"), "outcome": outcome, "error": error}));
        }
    }
    out
}

/// Failing nodes and when the scheduled reconcile tries them again.
static BACKOFF: Mutex<Option<HashMap<String, (u32, Instant)>>> = Mutex::new(None);

fn backoff_until(name: &str) -> Option<Instant> {
    let g = BACKOFF.lock().unwrap_or_else(|e| e.into_inner());
    g.as_ref()?.get(name).map(|(_, at)| *at)
}

fn note_outcome(name: &str, ok: bool) {
    let mut g = BACKOFF.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if ok {
        m.remove(name);
        return;
    }
    let failures = m.get(name).map_or(0, |(f, _)| *f) + 1;
    let wait = RECONCILE_EVERY
        .saturating_mul(1u32 << failures.min(6))
        .min(MAX_BACKOFF);
    m.insert(name.to_owned(), (failures, Instant::now() + wait));
}

/// Sends `want` to every node in name order, skipping those that already
/// run it, and stops at the first failure: the nodes after it keep their
/// version and show as drift (a partial rollout, reported per node). With
/// `patient`, nodes in backoff are skipped (`waiting`).
async fn roll_with(store: &Store, want: &Want, patient: bool) -> Vec<Step> {
    let nodes = match store.nodes().await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "could not read the node list");
            return Vec::new();
        }
    };
    // Manifests of older releases are made once, before any node is asked
    // (hashing a large release must not count against a node's answer time).
    if let Some(sites) = store.sites()
        && !nodes.is_empty()
    {
        for (site, id) in needed(store, want) {
            if let Err(e) = sites.manifest(&site, &id).await {
                tracing::warn!(site, id, error = %e, "no content manifest for a release the version serves");
            }
        }
    }
    // The body is the running version without the parts this build
    // lacks. A node may run a build that has them: sent this, it would
    // stop serving them and store the reduced document. So nothing is
    // sent, and every node says why.
    if !want.left_out.is_empty() {
        return nodes
            .iter()
            .map(|n| Step {
                name: n.name.clone(),
                outcome: "held",
                error: Some(left_out_warning(&want.left_out)),
                attempts: 0,
            })
            .collect();
    }
    let mut steps = Vec::with_capacity(nodes.len());
    let mut failed = false;
    for n in &nodes {
        let step = |outcome, error: Option<String>, attempts| Step {
            name: n.name.clone(),
            outcome,
            error,
            attempts,
        };
        if failed {
            steps.push(step(
                "not_tried",
                Some("stopped after a node failed".into()),
                0,
            ));
            continue;
        }
        if patient && backoff_until(&n.name).is_some_and(|at| at > Instant::now()) {
            steps.push(step(
                "waiting",
                Some("failed recently; tried again later".into()),
                0,
            ));
            continue;
        }
        let mut attempts = 0;
        let outcome = loop {
            attempts += 1;
            let s = match tokio::time::timeout(ANSWER_WITHIN, state(store, n, Some(want))).await {
                Ok(s) => s,
                Err(_) => NodeState {
                    error: Some(format!("no answer within {} s", ANSWER_WITHIN.as_secs())),
                    ..NodeState::default()
                },
            };
            let r = if !s.reachable {
                Err(PushError {
                    message: s.error.unwrap_or_else(|| "unreachable".into()),
                    retry: true,
                })
            } else if s.in_sync {
                Ok("in_sync")
            } else {
                push(store, n, want).await.map(|()| "applied")
            };
            match r {
                Ok(o) => break Ok(o),
                Err(e) if e.retry && attempts < ATTEMPTS => {
                    tokio::time::sleep(RETRY_AFTER).await;
                }
                Err(e) => break Err(e.message),
            }
        };
        match outcome {
            Ok(o) => {
                note_outcome(&n.name, true);
                steps.push(step(o, None, attempts));
            }
            Err(e) => {
                tracing::warn!(node = %n.name, error = %e, "node did not take the configuration");
                note_outcome(&n.name, false);
                failed = true;
                steps.push(step("failed", Some(e), attempts));
            }
        }
    }
    steps
}

/// A rollout right after an apply (nodes in backoff are tried too).
pub async fn roll(store: &Store, want: &Want) -> Vec<Step> {
    roll_with(store, want, false).await
}

/// The running version's document as the nodes get it.
async fn running(store: &Store) -> Result<Option<Want>> {
    let Some(id) = store.current_version().await? else {
        return Ok(None);
    };
    let Some(doc) = store.version_document(id).await? else {
        return Ok(None);
    };
    // A version saved by a build that had a module this one lacks: read
    // without those parts so the nodes' states can be compared, but not
    // sent to them ([`roll_with`]); the stored version stays whole, and
    // every node's state says so.
    let Ok((mut cfg, left_out)) =
        ployrix_gateway_config::GatewayConfig::from_stored_json(doc.as_bytes())
    else {
        return Ok(None);
    };
    note_left_out(id, &left_out);
    cfg.revision = Some(format!("admin-{id}"));
    Ok(serde_json::to_vec(&cfg).ok().map(|b| {
        let mut want = Want::new(b, id);
        want.left_out = left_out;
        want
    }))
}

/// Logs, once per version, what the nodes do not get of it.
fn note_left_out(id: i64, left_out: &[ployrix_gateway_config::modules::ModuleUse]) {
    static LOGGED: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    if left_out.is_empty() || LOGGED.swap(id, std::sync::atomic::Ordering::Relaxed) == id {
        return;
    }
    for u in left_out {
        tracing::error!(
            version = id,
            path = %u.path,
            what = %u.what,
            "this part of the running version is left out: it needs a module this build lacks, or it would trust nearly every peer as a proxy"
        );
    }
    tracing::error!(
        version = id,
        left_out = left_out.len(),
        "the running version holds parts this build leaves out (the AI gateway when it is not included, listener trusted_proxies that trust nearly every peer): those parts are NOT served by this gateway, and nothing is sent to the nodes until they are gone; the stored version is unchanged. Install a build with the `ai-gateway` feature if that is what is missing, or remove these parts with `ployrix-gateway config remove-unavailable`"
    );
}

/// The warning every node's state carries while the running version has
/// parts this build leaves out.
fn left_out_warning(left_out: &[ployrix_gateway_config::modules::ModuleUse]) -> String {
    format!(
        "the running version holds parts this build leaves out; not served here: {}. Nothing is sent to this node meanwhile (a node whose build has the AI gateway would lose those parts). Install a build with the `ai-gateway` feature on the panel's host if that is what is missing, or remove these parts with `ployrix-gateway config remove-unavailable`",
        ployrix_gateway_config::modules::describe_users(left_out)
    )
}

/// Every node's state against the running version.
pub async fn states(store: &Store) -> Result<Vec<NodeState>> {
    let want = running(store).await?;
    let mut out = Vec::new();
    for n in store.nodes().await? {
        let mut s = match tokio::time::timeout(ANSWER_WITHIN, state(store, &n, want.as_ref())).await
        {
            Ok(s) => s,
            Err(_) => NodeState {
                name: n.name.clone(),
                address: n.address.clone(),
                kind: n.kind.clone(),
                cert_not_after: n.cert_not_after,
                error: Some(format!("no answer within {} s", ANSWER_WITHIN.as_secs())),
                ..NodeState::default()
            },
        };
        // Error texts name the token file; readers get "its token file".
        if let Some(e) = &mut s.error
            && !n.token_file.is_empty()
        {
            *e = e.replace(&n.token_file, "its token file");
        }
        if let Some(w) = want.as_ref().filter(|w| !w.left_out.is_empty()) {
            s.warnings.push(left_out_warning(&w.left_out));
        }
        if let Some(at) = backoff_until(&n.name)
            && at > Instant::now()
        {
            s.warnings.push(format!(
                "failed recently; the next automatic attempt is in {} s",
                at.saturating_duration_since(Instant::now()).as_secs()
            ));
        }
        out.push(s);
    }
    Ok(out)
}

/// Pushes the running version to the nodes that do not run it, under the
/// apply lock (an apply in flight finishes first and rolls out itself).
/// `patient`: the scheduled reconcile, which leaves failing nodes alone
/// until their backoff ends.
pub async fn reconcile_with(store: &Store, author: &str, patient: bool) -> Result<Vec<Step>> {
    let _guard = store.lock_apply().await;
    let Some(want) = running(store).await? else {
        return Ok(Vec::new());
    };
    let steps = roll_with(store, &want, patient).await;
    if steps
        .iter()
        .any(|s| !matches!(s.outcome, "in_sync" | "waiting" | "held"))
    {
        store
            .audit_best_effort(
                author,
                "nodes.sync",
                &want.revision,
                serde_json::json!({"steps": steps}),
                "",
            )
            .await;
    }
    Ok(steps)
}

/// An operator's sync: every node is tried.
pub async fn reconcile(store: &Store, author: &str) -> Result<Vec<Step>> {
    reconcile_with(store, author, false).await
}

/// Checks the nodes every [`RECONCILE_EVERY`] and brings drifted ones back
/// to the running version (a node restarted without its state, or changed
/// by someone else); keeps the panel's client certificate fresh.
pub async fn schedule(store: &Store) {
    loop {
        tokio::time::sleep(RECONCILE_EVERY).await;
        match store.nodes().await {
            Ok(n) if n.is_empty() => continue,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the node list");
                continue;
            }
            Ok(n) => {
                if n.iter().any(Node::remote)
                    && let Err(e) = store.panel_identity().await
                {
                    tracing::warn!(error = %e, "could not renew the panel's node certificate");
                }
            }
        }
        if let Err(e) = reconcile_with(store, "system", true).await {
            tracing::warn!(error = %e, "node reconcile failed");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refusal_carries_the_nodes_reasons_cut_short() {
        let v = serde_json::json!({
            "error": "configuration rejected; the previous configuration stays live",
            "errors": [
                {"path": "", "message": "listener 'web' cannot bind 127.0.0.1:18080: Address already in use"},
                {"path": "routes[0]", "message": "bad\u{1b}[31m"},
                {"path": "x", "message": "a".repeat(400)},
                {"path": "y", "message": "fourth"}
            ]
        });
        let r = refusal(&v, http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(r.starts_with("configuration rejected; the previous configuration stays live (listener 'web' cannot bind"), "{r}");
        assert!(
            r.contains("routes[0]: bad[31m"),
            "control characters dropped: {r}"
        );
        assert!(!r.contains("fourth"), "three reasons at most: {r}");
        assert!(!r.contains(&"a".repeat(299)), "each reason cut short: {r}");
        assert_eq!(
            refusal(&serde_json::json!({}), http::StatusCode::BAD_GATEWAY),
            "answered 502 Bad Gateway"
        );
    }

    use super::*;

    #[test]
    fn names_and_addresses_are_checked() {
        assert!(check_name("edge-1").is_ok() && check_name("a_b").is_ok());
        assert!(
            check_name("").is_err()
                && check_name("a b").is_err()
                && check_name(&"x".repeat(64)).is_err()
        );
        let n = |address: &str| Node {
            name: "edge".into(),
            address: address.into(),
            kind: "local".into(),
            token_file: "/run/t".into(),
            token_sealed: None,
            cert_serial: None,
            prev_serial: None,
            cert_not_after: None,
            added_at: 0,
        };
        assert!(local_api(&n("127.0.0.1:9901")).is_ok());
        assert!(local_api(&n("unix:/run/gw.sock")).is_ok());
        let e = local_api(&n("10.0.0.2:9901")).err().unwrap_or_default();
        assert!(
            e.starts_with("node edge: 10.0.0.2:9901") && e.contains("loopback only"),
            "{e}"
        );
        assert!(local_api(&n("unix:relative")).is_err());
    }

    #[test]
    fn backoff_doubles_and_clears() {
        note_outcome("backoff-test", false);
        let first = backoff_until("backoff-test").unwrap();
        note_outcome("backoff-test", false);
        let second = backoff_until("backoff-test").unwrap();
        assert!(second > first);
        note_outcome("backoff-test", true);
        assert!(backoff_until("backoff-test").is_none());
    }

    /// The running version was saved by a build that had the AI Gateway
    /// (section, route, switch). The nodes get the other routes, what is
    /// missing is named for every node's state, and the stored version is
    /// not changed; a build with the module sends it whole.
    #[tokio::test]
    async fn a_running_version_that_uses_a_missing_module_is_sent_without_those_parts() {
        let dir = std::env::temp_dir().join(format!(
            "pgw-nodes-stored-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        let store = Store::open(&dir).await.expect("store");
        assert!(running(&store).await.expect("reads").is_none());
        let document = serde_json::json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
            "routes": [
                {"id": "llm", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
                 "middlewares": {"api_key": {}}, "action": {"type": "ai", "models": ["chat"]}},
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                 "action": {"type": "respond", "status": 204}}
            ],
            "api_gateway": {"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
                {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]},
            "ai_gateway": {
                "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
                "models": [{"name": "chat", "capabilities": ["chat"],
                            "targets": [{"provider": "local", "model": "m"}]}]
            },
            "modules": {"ai_gateway": {"enabled": true}}
        })
        .to_string();
        let id: i64 = sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'owner', '', 1, 1) RETURNING id")
            .bind(&document)
            .fetch_one(&store.pool)
            .await
            .expect("insert");

        let want = running(&store).await.expect("reads").expect("a version");
        assert_eq!(want.sequence, id);
        let sent: serde_json::Value = serde_json::from_slice(&want.body).expect("json");
        assert_eq!(sent["revision"], format!("admin-{id}"));
        if ployrix_gateway_config::ModuleId::AiGateway.built() {
            assert!(want.left_out.is_empty());
            assert_eq!(sent["routes"].as_array().map(Vec::len), Some(2));
            assert!(sent["ai_gateway"].is_object());
        } else {
            let paths: Vec<&str> = want.left_out.iter().map(|u| u.path.as_str()).collect();
            assert_eq!(
                paths,
                [
                    "ai_gateway",
                    "routes[0].action",
                    "modules.ai_gateway.enabled"
                ]
            );
            let ids: Vec<&str> = sent["routes"]
                .as_array()
                .expect("routes")
                .iter()
                .filter_map(|r| r["id"].as_str())
                .collect();
            assert!(sent.get("ai_gateway").is_none() && sent.get("modules").is_none());
            // The route is still there, refusing.
            assert_eq!(ids, ["llm", "site"]);
            let w = left_out_warning(&want.left_out);
            assert!(w.contains("route 'llm'") && w.contains("not served"), "{w}");
            assert!(w.contains("config remove-unavailable"), "{w}");
            // As a new write the stored document is refused.
            assert!(ployrix_gateway_config::GatewayConfig::from_json(document.as_bytes()).is_err());
        }
        assert_eq!(
            store.version_document(id).await.expect("reads").as_deref(),
            Some(document.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digests_match_the_gateway() {
        assert_eq!(
            digest(b"{}"),
            "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
    }
}
