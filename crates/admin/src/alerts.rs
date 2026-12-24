//! Alerts: what the panel finds wrong with the installation, told by mail
//! and to a webhook without anyone looking at a screen.
//!
//! Every [`EVERY`] the panel reads what it can already see: whether the
//! gateway answers, its certificates, the applications behind it, further
//! nodes, the last backup and the free disk space. A finding becomes an
//! alert once it was seen several times ([`Watch`]), so a restart or one
//! lost check wakes nobody, and ends after it was gone for as long. One
//! message says everything that is new; a problem that lasts is repeated
//! once a day.
//!
//! It works without settings: as soon as mail is set up, the owners are
//! told. What cannot be known (the gateway does not answer, so nothing is
//! known about its certificates) neither opens nor ends an alert.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::outbound;
use crate::store::{Result, Store, StoreError, now};
use crate::web::State;

/// How often the installation is looked at.
pub const EVERY: Duration = Duration::from_secs(30);
/// No message sooner than this after the last one on the same channel: what
/// happens in between is told together.
const PAUSE: i64 = 5 * 60;
/// A problem that lasts is told again after this long.
const AGAIN: i64 = 24 * 3600;
/// Looks (of [`EVERY`]) a passing problem must be seen for; the same number
/// without it end the alert.
const LOOKS: u8 = 3;
/// An alert that came back this often within [`RESTLESS_WITHIN`] ends only
/// after [`QUIET_LOOKS`] without it, so a target that comes and goes makes
/// one alert and not hundreds.
const RESTLESS: i64 = 3;
const RESTLESS_WITHIN: i64 = 6 * 3600;
const QUIET_LOOKS: u8 = 120;
/// Ended alerts are kept this long.
const KEEP: i64 = 90 * 86_400;
/// The most problems of one kind that become alerts of their own; the rest
/// are counted in one more.
const PER_KIND: usize = 20;
/// The longest a certificate that is not renewed by the gateway may have
/// left before it is reported.
const CERTIFICATE_DAYS: i64 = 14;
const CERTIFICATE_CRITICAL_DAYS: i64 = 3;
/// Free space is reported under both a share and a size (a tenth of a large
/// disk is plenty), and under [`DISK_LAST`] whatever the share.
const GIB: u64 = 1024 * 1024 * 1024;
const DISK_LOW: (u64, u64) = (10, 20 * GIB);
const DISK_CRITICAL: (u64, u64) = (3, 5 * GIB);
const DISK_LAST: u64 = GIB / 2;

const KEY: &str = "alerts";
const SECRET: &str = "alerts_webhook";

/// What an alert is about; each can be switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The gateway does not answer the panel.
    Gateway,
    /// A certificate expires, expired, cannot be read or is not issued.
    Certificates,
    /// Applications behind the gateway do not answer.
    Targets,
    /// Further gateway nodes are away or run another version.
    Nodes,
    /// Automatic backups fail.
    Backups,
    /// The disk is nearly full.
    Disk,
}

impl Kind {
    pub const ALL: [Self; 6] = [
        Self::Gateway,
        Self::Certificates,
        Self::Targets,
        Self::Nodes,
        Self::Backups,
        Self::Disk,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Certificates => "certificates",
            Self::Targets => "targets",
            Self::Nodes => "nodes",
            Self::Backups => "backups",
            Self::Disk => "disk",
        }
    }

    /// Looks before it becomes an alert. A certificate does not expire for
    /// a moment; everything else may be a restart.
    fn looks(self) -> u8 {
        match self {
            Self::Certificates | Self::Backups => 1,
            _ => LOOKS,
        }
    }
}

/// One problem as seen in one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    /// Tells it apart from others: `<kind>:<what>`.
    pub key: String,
    pub critical: bool,
    pub title: String,
    pub detail: String,
}

impl Finding {
    fn new(kind: Kind, what: &str, critical: bool, title: String, detail: String) -> Self {
        Self {
            kind,
            key: format!("{}:{what}", kind.id()),
            critical,
            title: line(&title, 200),
            detail: line(&detail, 500),
        }
    }
}

/// One look: the problems, and the kinds nothing could be learned about.
#[derive(Debug, Default)]
pub struct Look {
    pub findings: Vec<Finding>,
    pub unknown: HashSet<Kind>,
}

/// One line of text without control characters and paths of this machine,
/// at most `max` characters: details come from other programs and leave in
/// mails and webhooks.
fn line(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = crate::web::hide_paths(clean.trim()).into_owned();
    match clean.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &clean[..i]),
        None => clean,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The first few of `names`, and how many more there are.
fn some(names: &[&str]) -> String {
    let shown = names.iter().take(3).copied().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(3) {
        0 => shown,
        n => format!("{shown} and {n} more"),
    }
}

/// Problems with the applications behind the gateway, from its `/status`.
pub fn targets(status: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    for u in status["upstreams"].as_array().into_iter().flatten() {
        let id = u["id"].as_str().unwrap_or("?");
        let all = u["targets"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let down: Vec<&Value> = all
            .iter()
            .filter(|t| matches!(t["health"].as_str(), Some("unhealthy" | "failing")))
            .collect();
        if down.is_empty() {
            continue;
        }
        let names: Vec<&str> = down
            .iter()
            .map(|t| {
                t["name"]
                    .as_str()
                    .or(t["address"].as_str())
                    .unwrap_or("unknown address")
            })
            .collect();
        let why = down
            .iter()
            .find_map(|t| t["check_error"].as_str())
            .map(|e| format!(" Health check: {e}."))
            .unwrap_or_default();
        let none_left = down.len() == all.len();
        out.push(if none_left {
            Finding::new(
                Kind::Targets,
                id,
                true,
                format!("No server of \"{id}\" answers"),
                format!(
                    "{} failing: {}. Visitors of its sites get an error.{why}",
                    if all.len() == 1 {
                        "Its only server is".to_owned()
                    } else {
                        format!("All {} servers are", all.len())
                    },
                    some(&names)
                ),
            )
        } else {
            Finding::new(
                Kind::Targets,
                id,
                false,
                format!("{} of {} servers of \"{id}\" fail", down.len(), all.len()),
                format!(
                    "Failing: {}. The others take its requests.{why}",
                    some(&names)
                ),
            )
        });
    }
    out
}

/// Problems with the served certificates, from the gateway's
/// `/certificates`, at `now` (Unix seconds).
pub fn certificates(inventory: &Value, now: i64) -> Vec<Finding> {
    let list = inventory
        .as_array()
        .or_else(|| inventory["certificates"].as_array());
    let mut out = Vec::new();
    for c in list.into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let hosts: Vec<&str> = c["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let of = if hosts.is_empty() {
            format!("\"{name}\"")
        } else {
            some(&hosts)
        };
        let acme = c["source"] == "acme";
        let error = c["last_error"].as_str();
        let because = error
            .map(|e| format!(" The last attempt failed: {e}"))
            .unwrap_or_default();
        let ends = c["certificate"]["not_after_unix"].as_i64();
        let begins = c["certificate"]["not_before_unix"].as_i64();
        let mut push = |critical, title: String, detail: String| {
            out.push(Finding::new(
                Kind::Certificates,
                name,
                critical,
                title,
                detail,
            ));
        };
        match ends {
            Some(t) if t <= now => push(
                true,
                format!("The certificate of {of} has expired"),
                format!("Browsers refuse the site.{because}"),
            ),
            Some(t) => {
                // A certificate made for a few days is due for less.
                let life = begins.map_or(i64::MAX, |b| (t - b).max(1));
                let left = t - now;
                let warn = (CERTIFICATE_DAYS * 86_400).min(life / 4);
                let critical = (CERTIFICATE_CRITICAL_DAYS * 86_400).min(life / 10);
                if left > warn {
                    continue;
                }
                let what = if left < 2 * 86_400 {
                    plural((left / 3600) as usize, "hour", "hours")
                } else {
                    plural((left / 86_400) as usize, "day", "days")
                };
                push(
                    left <= critical,
                    format!("The certificate of {of} expires in {what}"),
                    if acme {
                        format!("The gateway should have renewed it by now.{because}")
                    } else {
                        "It is a file: the gateway does not renew it. Put the new one in its place or import it.".into()
                    },
                );
            }
            None => {
                if let Some(p) = c["problem"].as_str() {
                    push(
                        true,
                        format!("The certificate of {of} cannot be used"),
                        p.to_owned(),
                    );
                } else if acme && error.is_some() {
                    push(
                        true,
                        format!("No certificate could be issued for {of}"),
                        format!("The site has no HTTPS yet.{because}"),
                    );
                }
            }
        }
    }
    out
}

/// Problems with further nodes.
pub fn nodes(states: &[crate::nodes::NodeState]) -> Vec<Finding> {
    states
        .iter()
        .filter_map(|n| {
            let name = &n.name;
            let make = |critical, title: String, detail: String| {
                Some(Finding::new(Kind::Nodes, name, critical, title, detail))
            };
            if !n.reachable {
                return make(
                    true,
                    format!("Node \"{name}\" does not answer"),
                    n.error.clone().unwrap_or_else(|| "No answer.".into()),
                );
            }
            if n.ready == Some(false) {
                return make(
                    true,
                    format!("Node \"{name}\" takes no requests"),
                    "It answers the panel but says it is not ready.".into(),
                );
            }
            if !n.in_sync {
                return make(
                    false,
                    format!("Node \"{name}\" runs another configuration"),
                    n.warnings
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "It does not run the version of the panel.".into()),
                );
            }
            let t = n.cert_not_after?;
            let left = t - now();
            (left < 7 * 86_400).then(|| {
                make(
                    left < 2 * 86_400,
                    format!("The management certificate of node \"{name}\" ends soon"),
                    format!(
                        "{} left. Run `ployrix-gateway-admin node renew` on it.",
                        plural((left.max(0) / 86_400) as usize, "day", "days")
                    ),
                )
            })?
        })
        .collect()
}

/// A nearly full disk; `free` and `total` in bytes.
fn disk(free: u64, total: u64) -> Option<Finding> {
    let percent = free.saturating_mul(100).checked_div(total)?;
    let under = |(share, size)| percent < share && free < size;
    let critical = under(DISK_CRITICAL) || free < DISK_LAST.min(total / 10);
    (critical || under(DISK_LOW)).then(|| {
        Finding::new(
            Kind::Disk,
            "data",
            critical,
            if critical {
                "The disk is almost full".into()
            } else {
                "The disk is filling up".into()
            },
            format!(
                "{} MiB free ({percent} %) where the panel keeps its data. On a full disk certificates are not renewed and changes are not saved.",
                free / (1024 * 1024)
            ),
        )
    })
}

/// Many problems of one kind become one more alert that counts them: a
/// server that loses its network must not send a mail of 4,000 lines.
fn bounded(mut all: Vec<Finding>) -> Vec<Finding> {
    // The worst first, then by name, so the same ones are shown each time.
    all.sort_by(|a, b| b.critical.cmp(&a.critical).then_with(|| a.key.cmp(&b.key)));
    let mut count: HashMap<Kind, usize> = HashMap::new();
    let mut more: HashMap<Kind, (usize, bool)> = HashMap::new();
    let mut out = Vec::new();
    for f in all {
        let n = count.entry(f.kind).or_default();
        *n += 1;
        if *n <= PER_KIND {
            out.push(f);
        } else {
            let m = more.entry(f.kind).or_default();
            m.0 += 1;
            m.1 |= f.critical;
        }
    }
    for (kind, (n, critical)) in more {
        out.push(Finding::new(
            kind,
            "*more",
            critical,
            format!(
                "{n} more {} ({})",
                if n == 1 { "problem" } else { "problems" },
                kind.id()
            ),
            "Open the panel to see all of them.".into(),
        ));
    }
    out
}

/// Remembers what was seen in the last looks.
#[derive(Debug, Default)]
pub struct Watch {
    seen: HashMap<String, Seen>,
}

#[derive(Debug)]
struct Seen {
    kind: Kind,
    /// Looks with it, counted down by looks without it.
    looks: u8,
    /// Looks without it in a row.
    without: u8,
    last: Finding,
    open: bool,
    restless: bool,
}

/// What a look changes.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Opened(Finding),
    /// Still there, with other words or another severity.
    Changed(Finding),
    Ended(String),
}

impl Watch {
    /// Alerts that were open when the panel stopped: they end like any
    /// other once they are not seen again.
    pub fn resume(open: Vec<(Finding, bool)>) -> Self {
        Self {
            seen: open
                .into_iter()
                .map(|(f, restless)| {
                    (
                        f.key.clone(),
                        Seen {
                            kind: f.kind,
                            looks: LOOKS,
                            without: 0,
                            last: f,
                            open: true,
                            restless,
                        },
                    )
                })
                .collect(),
        }
    }

    pub fn look(&mut self, look: Look) -> Vec<Change> {
        let mut out = Vec::new();
        let mut now_seen = HashSet::new();
        for f in bounded(look.findings) {
            now_seen.insert(f.key.clone());
            let s = self.seen.entry(f.key.clone()).or_insert_with(|| Seen {
                kind: f.kind,
                looks: 0,
                without: 0,
                last: f.clone(),
                open: false,
                restless: false,
            });
            s.looks = s.looks.saturating_add(1).min(LOOKS * 2);
            s.without = 0;
            if s.open {
                if s.last != f {
                    out.push(Change::Changed(f.clone()));
                }
            } else if s.looks >= f.kind.looks() {
                s.open = true;
                out.push(Change::Opened(f.clone()));
            }
            s.last = f;
        }
        self.seen.retain(|key, s| {
            if now_seen.contains(key) || look.unknown.contains(&s.kind) {
                return true;
            }
            s.looks = s.looks.saturating_sub(1);
            s.without = s.without.saturating_add(1);
            if !s.open {
                return s.looks > 0;
            }
            let enough = if s.restless {
                QUIET_LOOKS
            } else {
                s.kind.looks()
            };
            if s.without >= enough {
                out.push(Change::Ended(key.clone()));
                return false;
            }
            true
        });
        out
    }

    fn set_restless(&mut self, key: &str) {
        if let Some(s) = self.seen.get_mut(key) {
            s.restless = true;
        }
    }
}

/// How a webhook wants to be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Everything as fields, for a program.
    Json,
    /// Slack, and what understands the same (Mattermost, Rocket.Chat).
    Slack,
    Discord,
    /// A bot's `sendMessage`; needs `chat`.
    Telegram,
}

/// Where alerts go. The webhook's URL is sealed and never shown: whoever
/// has it may write to the channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Mail addresses; empty: every owner.
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub muted: Vec<Kind>,
    #[serde(default)]
    pub webhook: Option<Webhook>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub format: Format,
    /// Telegram: the chat the bot writes to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    /// Write-only; left out in a change, the stored one stays.
    #[serde(default, skip_serializing)]
    pub url: Option<String>,
}

/// Without the URL: it is a secret.
impl std::fmt::Debug for Webhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Webhook")
            .field("format", &self.format)
            .field("url", &self.url.as_ref().map(|_| "***"))
            .finish_non_exhaustive()
    }
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            recipients: vec![],
            muted: vec![],
            webhook: None,
        }
    }
}

/// A webhook's URL taken apart: the server, and path with query. https, or
/// http to this machine; no credentials.
pub fn webhook_target(url: &str) -> std::result::Result<(outbound::Endpoint, String), String> {
    let bad = |why: &str| Err(format!("webhook URL: {why}"));
    if url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return bad("at most 2048 plain characters, no spaces");
    }
    if url.contains('#') {
        return bad("no fragment (#)");
    }
    let uri: http::Uri = match url.parse() {
        Ok(u) => u,
        Err(_) => return bad("not a URL"),
    };
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return bad("use an https:// URL");
    };
    if authority.as_str().contains('@') {
        return bad("no user name or password in it");
    }
    let origin = outbound::parse(&format!("{scheme}://{authority}/"), "webhook URL")?;
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    Ok((origin, target))
}

impl Settings {
    pub fn check(&self) -> std::result::Result<(), String> {
        if self.recipients.len() > 20 {
            return Err("at most 20 addresses".into());
        }
        if let Some(a) = self
            .recipients
            .iter()
            .find(|a| !crate::smtp::valid_address(a))
        {
            return Err(format!("{} is not a mail address", line(a, 80)));
        }
        if let Some(w) = &self.webhook {
            if let Some(u) = &w.url {
                webhook_target(u)?;
            }
            let chat = w.chat.as_deref().unwrap_or_default();
            if w.format == Format::Telegram && chat.is_empty() {
                return Err("Telegram needs the chat the bot writes to".into());
            }
            if chat.len() > 64
                || !chat
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'@'))
            {
                return Err("the chat is a number or @name".into());
            }
        }
        Ok(())
    }
}

pub async fn load(store: &Store) -> Result<Settings> {
    let mut s: Settings = match store.setting(KEY).await?.filter(|t| !t.is_empty()) {
        None => return Ok(Settings::default()),
        Some(t) => serde_json::from_str(&t).map_err(|e| StoreError::Other(e.to_string()))?,
    };
    if let Some(w) = &mut s.webhook {
        w.url = match store.setting(SECRET).await?.filter(|t| !t.is_empty()) {
            None => None,
            Some(sealed) => Some(
                String::from_utf8(store.open_sealed("alerts", "webhook", &sealed)?)
                    .map_err(|_| StoreError::Other("the sealed webhook URL is damaged".into()))?,
            ),
        };
    }
    Ok(s)
}

/// Stores the settings. A webhook without a URL keeps the stored one; no
/// webhook removes it.
pub async fn save(store: &Store, s: &Settings) -> Result<()> {
    s.check().map_err(StoreError::Other)?;
    match &s.webhook {
        None => store.set_setting(SECRET, "").await?,
        Some(Webhook { url: Some(u), .. }) => {
            let sealed = store.seal("alerts", "webhook", u.as_bytes())?;
            store.set_setting(SECRET, &sealed).await?;
        }
        Some(_) if store.setting(SECRET).await?.is_none_or(|t| t.is_empty()) => {
            return Err(StoreError::Other("enter the webhook's URL".into()));
        }
        Some(_) => {}
    }
    let text = serde_json::to_string(s).map_err(|e| StoreError::Other(e.to_string()))?;
    store.set_setting(KEY, &text).await
}

/// Who gets the mails: the addresses set, or every owner.
pub async fn recipients(store: &Store, s: &Settings) -> Result<Vec<String>> {
    if !s.recipients.is_empty() {
        return Ok(s.recipients.clone());
    }
    Ok(store
        .users()
        .await?
        .into_iter()
        .filter(|u| {
            u.role == crate::rbac::Role::Owner
                && !u.disabled
                && !crate::accounts::is_terminal_account(&u.email)
        })
        .map(|u| u.email)
        .collect())
}

/// An alert as kept in the database.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub id: i64,
    #[serde(skip)]
    pub key: String,
    pub kind: String,
    pub critical: bool,
    pub title: String,
    pub detail: String,
    pub opened_at: i64,
    pub ended_at: Option<i64>,
    #[serde(skip)]
    told: [(i64, Option<i64>); 2],
}

fn alert(r: &sqlx::sqlite::SqliteRow) -> std::result::Result<Alert, sqlx::Error> {
    Ok(Alert {
        id: r.try_get("id")?,
        key: r.try_get("key")?,
        kind: r.try_get("kind")?,
        critical: r.try_get("critical")?,
        title: r.try_get("title")?,
        detail: r.try_get("detail")?,
        opened_at: r.try_get("opened_at")?,
        ended_at: r.try_get("ended_at")?,
        told: [
            (r.try_get("mailed")?, r.try_get("mailed_at")?),
            (r.try_get("hooked")?, r.try_get("hooked_at")?),
        ],
    })
}

impl Store {
    pub async fn alerts_open(&self) -> Result<Vec<Alert>> {
        let rows = sqlx::query(
            "SELECT * FROM alerts WHERE ended_at IS NULL ORDER BY critical DESC, opened_at DESC, id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(alert)
            .collect::<std::result::Result<_, _>>()?)
    }

    pub async fn alerts_ended(&self, limit: i64) -> Result<Vec<Alert>> {
        let rows = sqlx::query(
            "SELECT * FROM alerts WHERE ended_at IS NOT NULL ORDER BY ended_at DESC, id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(alert)
            .collect::<std::result::Result<_, _>>()?)
    }

    async fn alert_change(&self, c: &Change, at: i64) -> Result<()> {
        match c {
            Change::Opened(f) => {
                sqlx::query("INSERT INTO alerts (key, kind, critical, title, detail, opened_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")
                    .bind(&f.key)
                    .bind(f.kind.id())
                    .bind(f.critical)
                    .bind(&f.title)
                    .bind(&f.detail)
                    .bind(at)
            }
            Change::Changed(f) => {
                sqlx::query("UPDATE alerts SET critical = ?, title = ?, detail = ? WHERE key = ? AND ended_at IS NULL")
                    .bind(f.critical)
                    .bind(&f.title)
                    .bind(&f.detail)
                    .bind(&f.key)
            }
            Change::Ended(key) => {
                sqlx::query("UPDATE alerts SET ended_at = ? WHERE key = ? AND ended_at IS NULL")
                    .bind(at)
                    .bind(key)
            }
        }
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Whether this problem came up often lately.
    async fn alert_restless(&self, key: &str, at: i64) -> Result<bool> {
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE key = ? AND opened_at > ?")
                .bind(key)
                .bind(at - RESTLESS_WITHIN)
                .fetch_one(&self.pool)
                .await?;
        Ok(n >= RESTLESS)
    }

    async fn alerts_prune(&self, at: i64) -> Result<()> {
        sqlx::query("DELETE FROM alerts WHERE ended_at < ?")
            .bind(at - KEEP)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Alerts that ended or were not told lately: what a message may say.
    async fn alerts_to_tell(&self, c: Channel, at: i64) -> Result<Vec<Alert>> {
        // `told` of an ended alert is 1 or 2 only when somebody heard of it.
        let q = match c {
            Channel::Mail => {
                "SELECT * FROM alerts WHERE ended_at IS NULL OR mailed IN (1, 2) ORDER BY critical DESC, id"
            }
            Channel::Webhook => {
                "SELECT * FROM alerts WHERE ended_at IS NULL OR hooked IN (1, 2) ORDER BY critical DESC, id"
            }
        };
        let rows = sqlx::query(q).fetch_all(&self.pool).await?;
        let all = rows
            .iter()
            .map(alert)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(all.into_iter().filter(|a| a.due(c, at)).collect())
    }

    async fn alerts_told(&self, c: Channel, told: &[Alert], at: i64) -> Result<()> {
        let q = match c {
            Channel::Mail => "UPDATE alerts SET mailed = ?, mailed_at = ? WHERE id = ?",
            Channel::Webhook => "UPDATE alerts SET hooked = ?, hooked_at = ? WHERE id = ?",
        };
        let mut tx = self.pool.begin().await?;
        for a in told {
            sqlx::query(q)
                .bind(a.level())
                .bind(at)
                .bind(a.id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    Mail,
    Webhook,
}

impl Alert {
    fn level(&self) -> i64 {
        match (self.ended_at, self.critical) {
            (Some(_), _) => 3,
            (None, true) => 2,
            (None, false) => 1,
        }
    }

    fn due(&self, c: Channel, now: i64) -> bool {
        let (told, at) = self.told[c as usize];
        self.level() > told || (self.ended_at.is_none() && at.is_some_and(|t| now - t >= AGAIN))
    }
}

/// The message about `alerts`: a subject and lines of text.
fn message(alerts: &[Alert], url: &str) -> (String, String) {
    let open: Vec<&Alert> = alerts.iter().filter(|a| a.ended_at.is_none()).collect();
    let ended: Vec<&Alert> = alerts.iter().filter(|a| a.ended_at.is_some()).collect();
    let subject = match (open.as_slice(), ended.as_slice()) {
        ([a], _) => a.title.clone(),
        ([], [a]) => format!("Solved: {}", a.title),
        ([], _) => format!("{} solved", plural(ended.len(), "problem", "problems")),
        _ => format!(
            "{} need attention",
            plural(open.len(), "problem", "problems")
        ),
    };
    let mut body = String::new();
    for a in &open {
        let word = if a.critical { "CRITICAL" } else { "Warning" };
        body.push_str(&format!("{word}: {}\n{}\n\n", a.title, a.detail));
    }
    for a in &ended {
        let took = a.ended_at.unwrap_or(a.opened_at) - a.opened_at;
        body.push_str(&format!(
            "Solved: {} (after {})\n\n",
            a.title,
            if took < 7200 {
                plural((took / 60).max(1) as usize, "minute", "minutes")
            } else {
                plural((took / 3600) as usize, "hour", "hours")
            }
        ));
    }
    body.push_str(&format!(
        "{}/#/settings/alerts\n",
        url.trim_end_matches('/')
    ));
    (subject, body)
}

/// Text for a chat that reads marks in it: no `@name` calls anybody, and
/// neither `[text](address)` nor an address becomes a link, with a scheme
/// or without (`www.example.com`).
fn quiet(s: &str) -> String {
    let s = s
        .replace('@', "@\u{200b}")
        .replace("](", "]\u{200b}(")
        .replace("://", ":\u{200b}//");
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        // Between a dot and a name; times and sizes stay as they are.
        if c == '.' && chars.peek().is_some_and(|c| c.is_alphabetic()) {
            out.push('\u{200b}');
        }
    }
    out
}

/// The webhook's body. Nothing in an alert can address people or make
/// links of its own.
fn hook_body(w: &Webhook, alerts: &[Alert], url: &str) -> Value {
    let quieted: Vec<Alert> = match w.format {
        // Slack's is read by Mattermost too, with marks of its own.
        Format::Slack | Format::Discord | Format::Telegram => alerts
            .iter()
            .map(|a| Alert {
                title: quiet(&a.title),
                detail: quiet(&a.detail),
                ..a.clone()
            })
            .collect(),
        Format::Json => Vec::new(),
    };
    let shown = if quieted.is_empty() { alerts } else { &quieted };
    let (subject, text) = message(shown, url);
    let cut = |s: String, max: usize| match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s,
    };
    let plain = format!("Ployrix Gateway: {subject}\n\n{text}");
    match w.format {
        Format::Json => json!({
            "source": "ployrix-gateway",
            "panel": url,
            "subject": subject,
            "text": text,
            "alerts": alerts,
        }),
        Format::Slack => json!({
            "text": cut(plain, 3500).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"),
        }),
        Format::Discord => json!({
            "content": cut(plain, 1900),
            "allowed_mentions": {"parse": []},
        }),
        Format::Telegram => json!({
            "chat_id": w.chat,
            "text": cut(plain, 4000),
            "link_preview_options": {"is_disabled": true},
        }),
    }
}

/// Posts to the webhook; an error names the server and never the URL.
async fn post(w: &Webhook, body: &Value) -> std::result::Result<(), String> {
    let url = w.url.as_deref().ok_or("the webhook has no URL")?;
    let (to, target) = webhook_target(url)?;
    let tls = Arc::new(outbound::client_config());
    let body = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let (status, _) =
        outbound::post_to(&to, &tls, &target, body, 64 * 1024, Duration::from_secs(15)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("{} answered {status}", to.host))
    }
}

/// No further address is written to in one go after this long.
const MAIL_WITHIN: Duration = Duration::from_secs(120);

async fn mail(
    store: &Store,
    to: &[String],
    subject: &str,
    body: &str,
) -> std::result::Result<(), String> {
    let mut failed = None;
    let mut sent = 0;
    let began = std::time::Instant::now();
    // One message each: nobody sees the others' addresses, and one address
    // the server refuses does not keep the rest from being told.
    for a in to {
        // A server that takes a minute for each keeps the next look waiting.
        if began.elapsed() > MAIL_WITHIN {
            failed = Some("the mail server is too slow for every address".into());
            break;
        }
        match crate::web::mail::send(store, a, &format!("[Ployrix Gateway] {subject}"), body).await
        {
            Ok(()) => sent += 1,
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) if sent == 0 => Err(e),
        Some(e) => {
            tracing::warn!(error = %e, "an alert did not reach every address");
            Ok(())
        }
        None => Ok(()),
    }
}

/// A test message on every channel that is set up: what was reached, or why
/// not.
pub async fn test(st: &State) -> std::result::Result<Value, String> {
    let e = |e: StoreError| e.to_string();
    let s = load(&st.store).await.map_err(e)?;
    let example = [Alert {
        id: 0,
        key: String::new(),
        kind: "test".into(),
        critical: false,
        title: "Test of the alerts".into(),
        detail: "Nothing is wrong: this message shows that alerts arrive.".into(),
        opened_at: now(),
        ended_at: None,
        told: [(0, None); 2],
    }];
    let mut out = json!({"mail": Value::Null, "webhook": Value::Null});
    if crate::web::mail::configured(&st.store).await.map_err(e)? {
        let to = recipients(&st.store, &s).await.map_err(e)?;
        let (subject, body) = message(&example, &st.panel.public_url);
        out["mail"] = match mail(&st.store, &to, &subject, &body).await {
            Ok(()) => json!({"sent_to": to}),
            Err(e) => json!({"error": e}),
        };
    }
    if let Some(w) = &s.webhook {
        out["webhook"] = match post(w, &hook_body(w, &example, &st.panel.public_url)).await {
            Ok(()) => json!({"sent": true}),
            Err(e) => json!({"error": e}),
        };
    }
    Ok(out)
}

/// What a look asks for besides the gateway's status.
#[derive(Debug, Clone, Copy)]
struct Also {
    nodes: bool,
    certificates: bool,
}

/// Looks at the installation once.
async fn look(st: &State, also: Also) -> Look {
    let mut l = Look::default();
    let answer = tokio::time::timeout(Duration::from_secs(15), st.gateway.get("/status")).await;
    let status = match answer {
        Ok(Ok(a)) if a.status.is_success() => Ok(a.json()),
        Ok(Ok(a)) => Err(format!("It answered {}.", a.status)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("No answer within 15 seconds.".into()),
    };
    match status {
        Ok(v) => {
            l.findings.extend(targets(&v));
            let inventory = async {
                if !also.certificates {
                    return None;
                }
                let a =
                    tokio::time::timeout(Duration::from_secs(60), st.gateway.get("/certificates"));
                a.await.ok()?.ok().filter(|a| a.status.is_success())
            };
            match inventory.await {
                Some(a) => l.findings.extend(certificates(&a.json(), now())),
                None => {
                    l.unknown.insert(Kind::Certificates);
                }
            }
        }
        Err(e) => {
            l.unknown.extend([Kind::Targets, Kind::Certificates]);
            l.findings.push(Finding::new(
                Kind::Gateway,
                "local",
                true,
                "The gateway does not answer".into(),
                format!("Sites may be down. {e}"),
            ));
        }
    }
    if also.nodes {
        match crate::nodes::states(&st.store).await {
            Ok(n) => l.findings.extend(nodes(&n)),
            Err(_) => {
                l.unknown.insert(Kind::Nodes);
            }
        }
    } else {
        l.unknown.insert(Kind::Nodes);
    }
    match backups(&st.store).await {
        Ok(f) => l.findings.extend(f),
        Err(_) => {
            l.unknown.insert(Kind::Backups);
        }
    }
    #[cfg(unix)]
    match rustix::fs::statvfs(st.store.dir()) {
        Ok(v) => l.findings.extend(disk(
            v.f_bavail.saturating_mul(v.f_frsize),
            v.f_blocks.saturating_mul(v.f_frsize),
        )),
        Err(_) => {
            l.unknown.insert(Kind::Disk);
        }
    }
    l
}

/// Automatic backups are on and the newest one is two intervals old: one
/// failure is tried again an hour later, this is more than that.
async fn backups(store: &Store) -> Result<Option<Finding>> {
    let (hours, _) = store.backup_policy().await?;
    if hours == 0 || store.user_count().await? == 0 {
        return Ok(None);
    }
    let Some(last) = store.backup_latest()? else {
        return Ok(None);
    };
    let age = now() - last;
    Ok((age > 2 * hours as i64 * 3600 + 3600).then(|| {
        Finding::new(
            Kind::Backups,
            "automatic",
            false,
            "Automatic backups do not succeed".into(),
            format!(
                "The newest backup is {} old. The reason is in the audit log.",
                plural((age / 3600) as usize, "hour", "hours")
            ),
        )
    }))
}

/// When each channel was last tried.
#[derive(Debug, Default)]
struct Told([i64; 2]);

/// One look and what follows from it.
async fn round(st: &State, watch: &mut Watch, told: &mut Told, n: u32) -> Result<()> {
    let s = load(&st.store).await?;
    // Nodes are asked over the network: every second look. For its
    // certificates the gateway reads every file: every tenth.
    let also = Also {
        nodes: n.is_multiple_of(2),
        certificates: n.is_multiple_of(10),
    };
    let mut l = look(st, also).await;
    if s.enabled {
        l.findings.retain(|f| !s.muted.contains(&f.kind));
        for k in &s.muted {
            l.unknown.remove(k);
        }
    } else {
        l = Look::default();
    }
    let at = now();
    for c in watch.look(l) {
        match &c {
            Change::Opened(f) => {
                tracing::warn!(kind = f.kind.id(), critical = f.critical, detail = %f.detail, "alert: {}", f.title);
            }
            Change::Ended(key) => tracing::info!(%key, "alert ended"),
            Change::Changed(_) => {}
        }
        st.store.alert_change(&c, at).await?;
        if let Change::Opened(f) = &c
            && st.store.alert_restless(&f.key, at).await?
        {
            watch.set_restless(&f.key);
        }
    }
    if n.is_multiple_of(120) {
        st.store.alerts_prune(at).await?;
    }
    if s.enabled {
        tell(st, &s, told, at).await?;
    }
    Ok(())
}

/// Tells what is due on every channel that is set up. A channel that fails
/// is tried again after the pause; the other one is not told twice.
async fn tell(st: &State, s: &Settings, told: &mut Told, at: i64) -> Result<()> {
    let url = &st.panel.public_url;
    // The webhook first: it takes seconds, a mail server may take minutes.
    for c in [Channel::Webhook, Channel::Mail] {
        let last = &mut told.0[c as usize];
        if at - *last < PAUSE {
            continue;
        }
        let ready = match c {
            Channel::Mail => crate::web::mail::configured(&st.store).await?,
            Channel::Webhook => s.webhook.is_some(),
        };
        if !ready {
            continue;
        }
        let due = st.store.alerts_to_tell(c, at).await?;
        if due.is_empty() {
            continue;
        }
        *last = at;
        let sent = match (c, &s.webhook) {
            (Channel::Webhook, Some(w)) => post(w, &hook_body(w, &due, url)).await,
            _ => {
                let (subject, body) = message(&due, url);
                let to = recipients(&st.store, s).await?;
                mail(&st.store, &to, &subject, &body).await
            }
        };
        match sent {
            Ok(()) => st.store.alerts_told(c, &due, at).await?,
            Err(e) => tracing::warn!(error = %e, channel = ?c, "alerts not sent; trying again"),
        }
    }
    Ok(())
}

/// The alerts still open from before, as [`Watch::resume`] takes them.
async fn resumed(store: &Store) -> Result<Watch> {
    let mut open = Vec::new();
    for a in store.alerts_open().await? {
        let Some(kind) = Kind::ALL.into_iter().find(|k| k.id() == a.kind) else {
            continue;
        };
        let restless = store.alert_restless(&a.key, now()).await?;
        open.push((
            Finding {
                kind,
                key: a.key,
                critical: a.critical,
                title: a.title,
                detail: a.detail,
            },
            restless,
        ));
    }
    Ok(Watch::resume(open))
}

/// Watches until the process ends.
pub async fn schedule(st: Arc<State>) {
    run(st, EVERY).await;
}

/// [`schedule`] with its own pace (tests).
pub async fn run(st: Arc<State>, every: Duration) {
    let mut told = Told::default();
    let mut watch = None;
    let mut n: u32 = 0;
    loop {
        tokio::time::sleep(every).await;
        let w = match &mut watch {
            Some(w) => w,
            None => match resumed(&st.store).await {
                Ok(w) => watch.insert(w),
                Err(e) => {
                    tracing::warn!(error = %e, "alerts");
                    continue;
                }
            },
        };
        if let Err(e) = round(&st, w, &mut told, n).await {
            tracing::warn!(error = %e, "alerts");
        }
        n = n.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(key: &str, critical: bool) -> Finding {
        Finding::new(Kind::Targets, key, critical, key.into(), String::new())
    }

    fn seen(f: &[Finding]) -> Look {
        Look {
            findings: f.to_vec(),
            unknown: HashSet::new(),
        }
    }

    #[test]
    fn a_passing_problem_wakes_nobody_and_a_lasting_one_opens_once() {
        let mut w = Watch::default();
        let f = finding("shop", true);
        // One or two looks (a restart): nothing.
        assert_eq!(w.look(seen(std::slice::from_ref(&f))), vec![]);
        assert_eq!(w.look(seen(std::slice::from_ref(&f))), vec![]);
        assert_eq!(w.look(seen(&[])), vec![]);
        assert_eq!(w.look(seen(&[])), vec![]);
        // Seen again and again: once.
        let changes: Vec<Change> = (0..10)
            .flat_map(|_| w.look(seen(std::slice::from_ref(&f))))
            .collect();
        assert_eq!(changes, vec![Change::Opened(f.clone())]);
        // Gone for a moment: still the same alert.
        assert_eq!(w.look(seen(&[])), vec![]);
        assert_eq!(w.look(seen(std::slice::from_ref(&f))), vec![]);
        // Gone for good: ended once.
        let changes: Vec<Change> = (0..10).flat_map(|_| w.look(seen(&[]))).collect();
        assert_eq!(changes, vec![Change::Ended(f.key)]);
    }

    /// A breaker lets a dead server be tried again now and then: seen in
    /// two looks of three, it is a problem all the same.
    #[test]
    fn a_problem_seen_most_of_the_time_opens() {
        let mut w = Watch::default();
        let f = finding("shop", true);
        let mut opened = 0;
        for i in 0..12 {
            let l = if i % 3 == 2 { vec![] } else { vec![f.clone()] };
            opened += w
                .look(seen(&l))
                .iter()
                .filter(|c| matches!(c, Change::Opened(_)))
                .count();
        }
        assert_eq!(opened, 1);
    }

    #[test]
    fn what_cannot_be_known_ends_nothing() {
        let mut w = Watch::default();
        let f = finding("shop", true);
        for _ in 0..3 {
            w.look(seen(std::slice::from_ref(&f)));
        }
        for _ in 0..50 {
            let l = Look {
                findings: vec![],
                unknown: HashSet::from([Kind::Targets]),
            };
            assert_eq!(w.look(l), vec![]);
        }
    }

    #[test]
    fn a_restless_alert_ends_only_after_a_long_quiet() {
        let mut w = Watch::resume(vec![(finding("shop", true), true)]);
        for _ in 1..QUIET_LOOKS {
            assert_eq!(w.look(seen(&[])), vec![]);
        }
        assert_eq!(w.look(seen(&[])).len(), 1);
    }

    #[test]
    fn thousands_of_problems_make_a_bounded_number_of_alerts() {
        let all: Vec<Finding> = (0..4000)
            .map(|i| finding(&format!("u{i:04}"), i == 3999))
            .collect();
        let mut w = Watch::default();
        let mut changes = vec![];
        for _ in 0..3 {
            changes.extend(w.look(seen(&all)));
        }
        assert_eq!(changes.len(), PER_KIND + 1);
        // The critical one is among those named.
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, Change::Opened(f) if f.title == "u3999"))
        );
        assert!(
            changes.iter().any(
                |c| matches!(c, Change::Opened(f) if f.title == "3980 more problems (targets)")
            ),
            "{changes:?}"
        );
    }

    #[test]
    fn targets_are_told_apart_by_what_visitors_notice() {
        let v = json!({"upstreams": [
            {"id": "fine", "targets": [{"address": "10.0.0.1:80", "health": "healthy"}]},
            {"id": "half", "targets": [{"address": "10.0.0.1:80", "health": "healthy"},
                {"address": "10.0.0.2:80", "name": "web2:80", "health": "failing"}]},
            {"id": "gone", "targets": [{"address": "10.0.0.3:80", "health": "unhealthy", "check_error": "connection refused"}]},
            {"id": "empty", "targets": []},
        ]});
        let f = targets(&v);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(!f[0].critical && f[0].detail.contains("web2:80"), "{f:?}");
        assert!(
            f[1].critical && f[1].detail.contains("connection refused"),
            "{f:?}"
        );
    }

    #[test]
    fn certificates_are_reported_when_they_should_have_been_renewed() {
        let day = 86_400;
        let now = 1_800_000_000;
        let cert = |name: &str, life: i64, left: i64, source: &str| {
            json!({"name": name, "source": source, "hosts": [format!("{name}.test")],
                "certificate": {"not_before_unix": now + left - life, "not_after_unix": now + left}})
        };
        let v = json!([
            cert("fresh", 90 * day, 60 * day, "acme"),
            cert("late", 90 * day, 10 * day, "acme"),
            cert("last", 90 * day, 2 * day, "file"),
            cert("over", 90 * day, -5, "file"),
            // Made for six days: two left is as planned.
            cert("short", 6 * day, 2 * day, "acme"),
            {"name": "never", "source": "acme", "hosts": ["never.test"], "acme_state": "failing", "last_error": "DNS problem"},
            {"name": "waiting", "source": "acme", "hosts": ["w.test"], "acme_state": "pending"},
            {"name": "torn", "source": "file", "hosts": [], "problem": "/etc/tls/torn.crt: not a certificate"},
        ]);
        let f = certificates(&v, now);
        let got: Vec<(&str, bool)> = f.iter().map(|f| (f.key.as_str(), f.critical)).collect();
        assert_eq!(
            got,
            [
                ("certificates:late", false),
                ("certificates:last", true),
                ("certificates:over", true),
                ("certificates:never", true),
                ("certificates:torn", true),
            ],
            "{f:?}"
        );
        assert!(
            !f[4].detail.contains("/etc/tls"),
            "paths stay on the machine: {f:?}"
        );
    }

    #[test]
    fn a_small_or_a_large_disk_is_judged_by_what_is_left() {
        assert_eq!(disk(50 * GIB, 100 * GIB), None);
        assert!(!disk(8 * GIB, 100 * GIB).expect("low").critical);
        assert!(disk(2 * GIB, 100 * GIB).expect("full").critical);
        assert!(disk(200 * 1024 * 1024, 4 * GIB).expect("full").critical);
        // A share that is small, of a disk that is large.
        assert_eq!(disk(100 * GIB, 4000 * GIB), None);
        assert!(!disk(18 * GIB, 900 * GIB).expect("low").critical);
        // A tiny volume half empty is not full.
        assert_eq!(disk(100 * 1024 * 1024, 200 * 1024 * 1024), None);
        assert_eq!(disk(0, 0), None);
    }

    fn row(id: i64, critical: bool, ended: bool, told: (i64, Option<i64>)) -> Alert {
        Alert {
            id,
            key: format!("targets:{id}"),
            kind: "targets".into(),
            critical,
            title: format!("<@everyone> & {id}"),
            detail: "d".into(),
            opened_at: 1_000,
            ended_at: ended.then_some(1_600),
            told: [told, (0, None)],
        }
    }

    #[test]
    fn a_message_goes_out_for_news_and_once_a_day() {
        let due = |a: &Alert, now| a.due(Channel::Mail, now);
        assert!(due(&row(1, false, false, (0, None)), 1_000));
        assert!(!due(&row(1, false, false, (1, Some(1_000))), 1_030));
        assert!(
            due(&row(1, true, false, (1, Some(1_000))), 1_030),
            "it got worse"
        );
        assert!(
            !due(&row(1, false, false, (2, Some(1_000))), 1_030),
            "it got better"
        );
        assert!(due(&row(1, true, false, (2, Some(1_000))), 1_000 + AGAIN));
        assert!(due(&row(1, true, true, (2, Some(1_000))), 1_700), "its end");
        assert!(!due(
            &row(1, true, true, (3, Some(1_000))),
            1_000 + 2 * AGAIN
        ));
    }

    #[test]
    fn a_webhook_message_cannot_address_people() {
        let hook = |format| Webhook {
            format,
            chat: Some("-100".into()),
            url: None,
        };
        let a = [
            row(1, true, false, (0, None)),
            row(2, true, true, (2, None)),
        ];
        let slack = hook_body(&hook(Format::Slack), &a, "https://gw.test");
        let text = slack["text"].as_str().expect("text");
        assert!(
            text.contains("&lt;@\u{200b}everyone&gt; &amp; 1") && !text.contains('<'),
            "{text}"
        );
        assert!(
            text.contains("Solved: ") && text.contains("10 minutes"),
            "{text}"
        );
        let discord = hook_body(&hook(Format::Discord), &a, "https://gw.test");
        assert_eq!(discord["allowed_mentions"], json!({"parse": []}));
        let many: Vec<Alert> = (0..200).map(|i| row(i, true, false, (0, None))).collect();
        let discord = hook_body(&hook(Format::Discord), &many, "https://gw.test");
        assert!(discord["content"].as_str().expect("text").chars().count() <= 1901);
        // Marks in a text (a site's name, an error from elsewhere) stay text.
        let mut marked = a.clone();
        marked[0].title = "@everyone [log in](https://evil.test)".into();
        marked[0].detail = "see https://evil.test @ops".into();
        for f in [Format::Slack, Format::Discord, Format::Telegram] {
            let body = hook_body(&hook(f), &marked, "https://gw.test");
            let said = body["text"].as_str().or(body["content"].as_str()).unwrap();
            for mark in ["@everyone", "@ops", "](", "https://evil"] {
                assert!(!said.contains(mark), "{mark}: {said}");
            }
            assert!(said.contains("https://gw.test/#/settings/alerts"));
        }
        let json = hook_body(&hook(Format::Json), &a, "https://gw.test");
        assert_eq!(json["alerts"][0]["critical"], true);
        assert_eq!(json["alerts"][0].get("key"), None);
    }

    #[test]
    fn a_webhook_goes_to_https_or_to_this_machine() {
        for good in [
            "https://hooks.slack.com/services/T0/B0/xyz",
            "https://chat.example.com/v1/spaces/A/messages?key=a&token=b%3D",
            "https://api.telegram.org/bot12:ab-c/sendMessage",
            "http://127.0.0.1:9000/x",
        ] {
            assert!(webhook_target(good).is_ok(), "{good}");
        }
        let (e, t) = webhook_target("https://a.test:8443/x?y=z").expect("ok");
        assert_eq!(
            (e.host.as_str(), e.port, t.as_str()),
            ("a.test", 8443, "/x?y=z")
        );
        for bad in [
            "http://example.com/x",
            "https://user:pw@example.com/x",
            "https://example.com/a b",
            "https://example.com/a\r\nX: y",
            "https://example.com/#x",
            "ftp://example.com/",
            "/x",
            "",
        ] {
            let e = webhook_target(bad).expect_err(bad);
            assert!(!e.contains("pw@"), "{e}");
        }
    }

    #[test]
    fn the_webhooks_url_is_neither_shown_nor_written() {
        let s = Settings {
            webhook: Some(Webhook {
                format: Format::Slack,
                chat: None,
                url: Some("https://hooks.test/secret-part".into()),
            }),
            ..Settings::default()
        };
        let shown = format!("{s:?} {}", serde_json::to_string(&s).expect("json"));
        assert!(!shown.contains("secret-part"), "{shown}");
    }
}
