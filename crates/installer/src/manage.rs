//! `ployrix-gateway manage`: the terminal management center.
//!
//! Everything it shows and changes goes through the management API with an
//! API token ([`ployrix_gateway_admin::client`]); it has no configuration
//! logic of its own. Network calls run on a worker thread; the draw loop
//! only reads finished results, so a slow or unreachable API never freezes
//! the screen. Only the screen in front is refreshed, on a bounded timer.
//!
//! Every screen reads an endpoint the web panel uses too, and every change
//! is a request to the same API: the terminal builds requests or edits a
//! copy of the document, and the API plans, validates, authorizes and
//! audits. What the API refuses to an API token (it decides; node invites
//! need a signed-in session today) is shown as its answer.

mod build;
mod editor;
pub mod input;
mod keys;
mod live;
mod picker;
pub(crate) mod table;
pub mod wrap;
use ployrix_gateway_admin::topology;

use crate::terminal_input;
use build::{MwKind, Scope, rf};
use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use http::Method;
use ployrix_gateway_admin::cli::{Change, diff};
use ployrix_gateway_admin::client::{Client, ClientError, Target, sanitize, unknown_option};
use ployrix_gateway_admin::domains::{Readiness, in_the_way, readiness, served_line};
use ployrix_gateway_config::{AccessStep, GatewayConfig, MiddlewareKind, Route};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, List, ListItem, Paragraph, Row, Table, TableState, Wrap};
use serde_json::{Value, json};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use table::Tone;

use crate::brand::{self, BAD, MUTED, OK, WARN};

/// How the screens are listed, by the terminal's width: a full sidebar
/// with the logo, a rail of keys and initials, or one line at the top.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Nav {
    Full,
    /// Named entries without the logo (80-column terminals).
    Compact,
    Rail,
    Bar,
}

impl Nav {
    fn for_width(w: u16) -> Self {
        if w >= 110 {
            Self::Full
        } else if w >= 76 {
            Self::Compact
        } else if w >= 56 {
            Self::Rail
        } else {
            Self::Bar
        }
    }
}

/// Below this the screens do not fit; a note asks for a larger terminal.
const MIN_COLS: u16 = 40;
const MIN_ROWS: u16 = 10;
/// From this width of the main area on, a details panel shows every
/// column of the selected row beside the table.
const DETAILS_FROM: u16 = 90;
const DETAILS_W: u16 = 40;

/// The rail's width.
const RAIL: u16 = 5;

/// Screens whose rows may be sorted: not the tree, nor the key-value
/// screens whose order carries meaning.
fn sortable(s: Screen) -> bool {
    !matches!(s, Screen::Topology | Screen::Overview | Screen::Inspector)
}

/// What the last frame drew where, for the mouse: the sidebar's entries and
/// the rows of the list in front (its area and the index of its top row).
/// Everything here comes from the areas the frame was drawn in, so it is
/// right after any resize; nothing is a fixed coordinate.
#[derive(Default, Debug)]
struct Hits {
    /// The window was too small: it showed a note that says so, and nothing
    /// else.
    too_small: bool,
    nav: Vec<(Rect, Screen)>,
    rows: Option<(Rect, usize)>,
    /// The table's header cells and their columns.
    head: Vec<(Rect, usize)>,
    /// The dialog in front, if any: while one is open, only it gets the
    /// mouse (a click elsewhere does nothing, never what lies beneath).
    modal: Option<Rect>,
    /// What can be clicked inside it (or on the screen when none is open).
    clicks: Vec<(Rect, Click)>,
    /// How far the help overlay can scroll at the size last drawn.
    help_max: usize,
    /// The same for the preview or the text in front; none before its first
    /// frame, which holds back what goes too far.
    text_max: Option<usize>,
    /// The first row the order editor showed.
    order_first: usize,
}

/// What has the keys and the mouse: a dialog, or the screen itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    Screen,
    Palette,
    Menu,
    Order,
    Form,
    Picker,
    Viewer,
    Confirm,
    Help,
}

/// The key an actions-menu entry stands for: its first key ("Enter e" is
/// Enter).
fn menu_key(keys: &str) -> Option<KeyCode> {
    let first = keys.split_whitespace().next()?;
    match first {
        "Enter" => Some(KeyCode::Enter),
        _ => {
            let mut c = first.chars();
            match (c.next(), c.next()) {
                (Some(ch), None) => Some(KeyCode::Char(ch)),
                _ => None,
            }
        }
    }
}

/// A clickable thing in a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Click {
    /// A button: the key it stands for, so the mouse and the keyboard run
    /// the same code.
    Key(KeyCode),
    /// A form field: its index and the column where its text starts.
    Field { field: usize, x: u16, cols: u16 },
    /// An entry of a list in a dialog (palette, picker, order editor).
    Item(usize),
    /// A choice field's ◂ or ▸: the previous or next choice.
    Cycle { field: usize, by: isize },
}

fn inside(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

/// Points kept for the Overview's charts (a reading every 3 s: 3 minutes).
const RATE_POINTS: usize = 60;

/// `points` as a line of block characters scaled to their highest value;
/// all zero draws the lowest block.
fn spark(points: impl Iterator<Item = f64>) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let p: Vec<f64> = points.collect();
    let max = p.iter().copied().fold(0.0_f64, f64::max);
    p.iter()
        .map(|x| {
            if max <= 0.0 {
                BARS[0]
            } else {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let i = ((x / max) * 7.0).round() as usize;
                BARS[i.min(7)]
            }
        })
        .collect()
}

/// Screens read in the background for the sidebar's badges.
const WATCHED: [Screen; 3] = [Screen::Upstreams, Screen::Certificates, Screen::Nodes];
/// How often each of them is read, and the gap between two reads.
const WATCH_EVERY: Duration = Duration::from_secs(30);
const WATCH_GAP: Duration = Duration::from_secs(5);

/// Rows moved by one turn of the mouse wheel.
const WHEEL: usize = 3;

/// Rows moved by PageUp and PageDown.
const PAGE: usize = 10;

/// As [`sanitize`], which takes the first 2000 characters only, for a text
/// of any length.
fn sanitize_all(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while !rest.is_empty() {
        let end = rest.char_indices().nth(1000).map_or(rest.len(), |(i, _)| i);
        let (part, more) = rest.split_at(end);
        out.push_str(&sanitize(part));
        rest = more;
    }
    out
}

/// Where a key that scrolls moves a text whose first row shown is `at`;
/// none for any other key. `max` is how far it could scroll at its last
/// frame: a position past that would take keys to come back from.
fn scrolled(code: KeyCode, at: usize, max: Option<usize>) -> Option<usize> {
    let max = max.unwrap_or(usize::MAX);
    let at = at.min(max);
    let to = match code {
        KeyCode::Down | KeyCode::Char('j') => at.saturating_add(1),
        KeyCode::Up | KeyCode::Char('k') => at.saturating_sub(1),
        KeyCode::PageDown => at.saturating_add(PAGE),
        KeyCode::PageUp => at.saturating_sub(PAGE),
        KeyCode::Home => 0,
        KeyCode::End => max,
        _ => return None,
    };
    Some(to.min(max))
}

/// The most characters a field takes: room for the 256 names or address
/// ranges a route may have.
const MAX_FIELD: usize = 64 * 1024;

/// The same for a secret.
const MAX_SECRET: usize = 100;

/// The same for the command palette and the filter.
const MAX_SEARCH: usize = 100;

/// How many characters of one value a preview shows, and of all changes
/// together: it is broken into rows anew for every frame. What is left out
/// is said.
const MAX_VALUE: usize = 20_000;
const MAX_PREVIEW: usize = 100_000;

/// How long after a letter that is no answer to a confirmation the next key
/// still counts as part of the same word; and how long after an answer the
/// same key still counts as that answer.
const WORD: Duration = Duration::from_secs(1);

/// Screens backed by an existing API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Routes,
    Upstreams,
    Certificates,
    Middleware,
    Security,
    Cache,
    History,
    Diagnostics,
    Settings,
    /// Docker discovery (after Settings: `Tab` or the palette; `1`-`0`
    /// keep their screens).
    Containers,
    /// Requests per route from the gateway's counters (after Containers):
    /// the panel's live stream while in front, polling when it fails.
    Traffic,
    /// How traffic flows: listener, host, route, middlewares, upstream,
    /// targets with health.
    Topology,
    /// Further gateway nodes the panel feeds, pending invites; sync.
    Nodes,
    /// Static sites, their releases and the routes serving them; serve.
    Sites,
    /// Route Inspector: which route each listener gives a request.
    Inspector,
}

/// Number of screens.
pub const SCREENS: usize = 16;

/// One API read behind a screen. A screen with several reads gets an
/// object keyed by `key`; `post` sends `{}` with POST (running Doctor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub key: &'static str,
    pub path: &'static str,
    pub post: bool,
}

const fn get(key: &'static str, path: &'static str) -> Source {
    Source {
        key,
        path,
        post: false,
    }
}

const STATUS: &[Source] = &[get("", "/api/v1/gateway/status")];
const CONFIG: &[Source] = &[get("", "/api/v1/config")];

impl Screen {
    pub const ALL: [Screen; SCREENS] = [
        Screen::Overview,
        Screen::Routes,
        Screen::Upstreams,
        Screen::Certificates,
        Screen::Middleware,
        Screen::Security,
        Screen::Cache,
        Screen::History,
        Screen::Diagnostics,
        Screen::Settings,
        Screen::Containers,
        Screen::Traffic,
        Screen::Topology,
        Screen::Nodes,
        Screen::Sites,
        Screen::Inspector,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Screen::Overview => "Overview",
            Screen::Routes => "Routes",
            Screen::Upstreams => "Upstreams",
            Screen::Certificates => "Certificates",
            Screen::Middleware => "Middleware",
            Screen::Security => "Security",
            Screen::Cache => "Cache",
            Screen::History => "History",
            Screen::Diagnostics => "Diagnostics",
            Screen::Settings => "Settings",
            Screen::Containers => "Containers",
            Screen::Traffic => "Traffic",
            Screen::Topology => "Topology",
            Screen::Nodes => "Nodes",
            Screen::Sites => "Sites",
            Screen::Inspector => "Inspector",
        }
    }

    /// How often the screen in front is refreshed; `None`: only when first
    /// shown and on `r` (Doctor runs checks, so it is never polled; the
    /// Inspector asks only when the operator does).
    pub fn interval(self) -> Option<Duration> {
        Some(Duration::from_secs(match self {
            Screen::Overview => 3,
            Screen::Upstreams | Screen::Containers | Screen::Traffic => 5,
            Screen::Topology => 10,
            Screen::Certificates | Screen::Cache | Screen::Security | Screen::Nodes => 15,
            Screen::Routes | Screen::Middleware | Screen::History | Screen::Sites => 30,
            Screen::Settings => 60,
            Screen::Diagnostics | Screen::Inspector => return None,
        }))
    }

    /// The API reads behind the screen; all exist in the web panel too.
    pub fn sources(self) -> &'static [Source] {
        const CACHE: &[Source] = &[get("", "/api/v1/cache/stats")];
        const HISTORY: &[Source] = &[get("", "/api/v1/config/versions")];
        const CERTIFICATES: &[Source] = &[get("", "/api/v1/certificates")];
        const CONTAINERS: &[Source] = &[get("", "/api/v1/containers")];
        const TRAFFIC: &[Source] = &[get("", "/api/v1/traffic/routes")];
        const MIDDLEWARE: &[Source] = &[
            get("config", "/api/v1/config"),
            get("sets", "/api/v1/middleware-sets"),
        ];
        const SECURITY: &[Source] = &[
            get("posture", "/api/v1/security/posture"),
            get("waf", "/api/v1/waf"),
            get("audit", "/api/v1/audit?limit=100"),
        ];
        const DOCTOR: &[Source] = &[Source {
            key: "",
            path: "/api/v1/doctor/run",
            post: true,
        }];
        const NODES: &[Source] = &[get("", "/api/v1/nodes")];
        // The panel's Topology view: structure from the document, target
        // health from the gateway (drawn without it when it fails).
        const TOPOLOGY: &[Source] = &[
            get("config", "/api/v1/config"),
            get("status", "/api/v1/gateway/status"),
        ];
        // The configuration says which route serves which release, and is
        // the document a serve changes.
        const SITES: &[Source] = &[
            get("sites", "/api/v1/sites"),
            get("config", "/api/v1/config"),
        ];
        const SETTINGS: &[Source] = &[
            get("system", "/api/v1/system"),
            get("modules", "/api/v1/modules"),
            get("users", "/api/v1/users"),
            get("tokens", "/api/v1/tokens"),
        ];
        match self {
            Screen::Overview | Screen::Upstreams => STATUS,
            Screen::Certificates => CERTIFICATES,
            Screen::Routes => CONFIG,
            Screen::Middleware => MIDDLEWARE,
            Screen::Cache => CACHE,
            Screen::History => HISTORY,
            Screen::Security => SECURITY,
            Screen::Diagnostics => DOCTOR,
            Screen::Settings => SETTINGS,
            Screen::Containers => CONTAINERS,
            Screen::Traffic => TRAFFIC,
            Screen::Topology => TOPOLOGY,
            Screen::Nodes => NODES,
            Screen::Sites => SITES,
            // A question from the form (`POST /inspect`), never polled.
            Screen::Inspector => &[],
        }
    }
}

/// The answer of a screen with several reads: an object keyed by source.
/// A read this token may not make (or that failed) becomes
/// `{"error": …}` under its key, so one forbidden section does not hide the
/// others; the screen fails only when every read failed.
pub fn combine(parts: Vec<(&'static str, Result<Value, String>)>) -> Result<Value, String> {
    let mut out = serde_json::Map::new();
    let mut last = None;
    let mut ok = false;
    for (k, r) in parts {
        match r {
            Ok(v) => {
                ok = true;
                out.insert(k.into(), v);
            }
            Err(e) => {
                out.insert(k.into(), json!({ "error": e }));
                last = Some(e);
            }
        }
    }
    match (ok, last) {
        (false, Some(e)) => Err(e),
        _ => Ok(Value::Object(out)),
    }
}

/// What a screen holds.
#[derive(Clone, Default)]
pub enum Data {
    #[default]
    Empty,
    Ready(Value),
    Failed(String),
}

/// A table: column titles and rows of plain (sanitized) cells.
#[derive(Debug, Clone, PartialEq)]
pub struct Rows {
    pub head: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

fn s(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(x) => sanitize(x),
        other => sanitize(&other.to_string()),
    }
}

/// A Unix time from the API as a UTC date; `-` when absent.
fn when(v: &Value) -> String {
    match v.as_i64() {
        Some(t) => table::utc(t),
        None => s(v),
    }
}

fn list(v: &Value) -> String {
    v.as_array()
        .map(|a| a.iter().map(s).collect::<Vec<_>>().join(", "))
        .unwrap_or_else(|| "-".into())
}

/// Rows of a table screen from its API answer.
pub fn rows(screen: Screen, v: &Value) -> Rows {
    match screen {
        Screen::Routes => Rows {
            head: vec!["ID", "HOSTS", "PATH", "ACTION"],
            rows: v["document"]["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    let kind = s(&r["action"]["type"]);
                    // An origin redirect answers every request before the
                    // action runs: that is what the route does.
                    let action = if let Some((to, status)) = topology::away(r) {
                        format!("redirect {status} → {}", sanitize(to))
                    } else {
                        let action = &r["action"];
                        match (action["upstream"].as_str(), action["to"].as_str()) {
                            (Some(u), _) => format!("{kind} → {}", sanitize(u)),
                            // A redirect to a URL: its status (302 when
                            // the document leaves it out) and target.
                            (None, Some(to)) if kind == "redirect" => format!(
                                "redirect {} → {}{}",
                                action["status"].as_u64().unwrap_or(302),
                                sanitize(to),
                                if action["keep_query"] == true {
                                    " (+query)"
                                } else {
                                    ""
                                }
                            ),
                            _ => kind,
                        }
                    };
                    vec![
                        s(&r["id"]),
                        list(&r["hosts"]),
                        ployrix_gateway_admin::topology::shown_path(r),
                        action,
                    ]
                })
                .collect(),
        },
        Screen::Certificates => {
            let now = unix_now();
            Rows {
                head: vec![
                    "NAME",
                    "SOURCE",
                    "STATE",
                    "DAYS LEFT",
                    "HOSTS",
                    "ISSUER",
                    "PROBLEM",
                ],
                rows: arr(v)
                    .map(|c| {
                        let end = c["certificate"]["not_after_unix"].as_u64();
                        vec![
                            s(&c["name"]),
                            s(&c["source"]),
                            certificate_state(c, now).into(),
                            end.map_or(String::new(), |t| {
                                ((i128::from(t) - i128::from(now)) / 86_400).to_string()
                            }),
                            list(&c["hosts"]),
                            c["certificate"]["issuer"]
                                .as_str()
                                .map_or(String::new(), sanitize),
                            c["problem"]
                                .as_str()
                                .or_else(|| c["last_error"].as_str())
                                .map_or(String::new(), sanitize),
                        ]
                    })
                    .collect(),
            }
        }
        Screen::History => {
            let current = v["current"].as_i64();
            Rows {
                head: vec!["", "VERSION", "CREATED (UTC)", "AUTHOR", "NOTE"],
                rows: v["versions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|x| {
                        vec![
                            if x["id"].as_i64() == current {
                                "●".into()
                            } else {
                                String::new()
                            },
                            s(&x["id"]),
                            when(&x["created_at"]),
                            s(&x["author"]),
                            x["note"].as_str().map_or(String::new(), sanitize),
                        ]
                    })
                    .collect(),
            }
        }
        Screen::Upstreams => Rows {
            head: vec!["UPSTREAM", "TARGET", "HEALTH", "2XX", "4XX", "5XX"],
            rows: arr(&v["upstreams"])
                .flat_map(|u| {
                    let id = s(&u["id"]);
                    let targets: Vec<&Value> = arr(&u["targets"]).collect();
                    if targets.is_empty() {
                        return vec![vec![
                            id,
                            "no target".into(),
                            "-".into(),
                            "-".into(),
                            "-".into(),
                            "-".into(),
                        ]];
                    }
                    targets
                        .into_iter()
                        .map(|t| {
                            let name = match (&t["name"], &t["address"]) {
                                (Value::String(n), a) => format!("{} ({})", sanitize(n), s(a)),
                                (_, a) => s(a),
                            };
                            vec![
                                id.clone(),
                                name,
                                match ployrix_gateway_admin::topology::target_health(t) {
                                    Some("healthy") => "healthy".into(),
                                    Some("unchecked") => "unchecked".into(),
                                    Some("failing") => "FAILING".into(),
                                    _ => "DOWN".into(),
                                },
                                s(&t["responses"]["2xx"]),
                                s(&t["responses"]["4xx"]),
                                s(&t["responses"]["5xx"]),
                            ]
                        })
                        .collect()
                })
                .collect(),
        },
        Screen::Middleware => Rows {
            head: vec!["ROUTE", "HOSTS", "MIDDLEWARES", "WAF"],
            rows: arr(&v["config"]["document"]["routes"])
                .map(|r| {
                    vec![
                        s(&r["id"]),
                        list(&r["hosts"]),
                        middleware_names(&r["middlewares"]),
                        r["waf"]["mode"].as_str().map_or("-".into(), sanitize),
                    ]
                })
                .collect(),
        },
        Screen::Security => Rows {
            head: vec!["WHEN (UTC)", "ACTOR", "ACTION", "TARGET", "IP"],
            rows: arr(&v["audit"])
                .map(|e| {
                    vec![
                        when(&e["at"]),
                        s(&e["actor"]),
                        s(&e["action"]),
                        s(&e["target"]),
                        s(&e["ip"]),
                    ]
                })
                .collect(),
        },
        Screen::Traffic => traffic_rows(v),
        Screen::Topology => Rows {
            head: vec!["LISTENER › HOST › ROUTE › MIDDLEWARES › UPSTREAM › TARGETS"],
            rows: topology::lines(v)
                .iter()
                .map(|l| vec![topology::indented(l)])
                .collect(),
        },
        Screen::Containers => Rows {
            head: vec!["CONTAINER", "COMPOSE", "NETWORKS", "PORTS", "ROUTING"],
            rows: arr(&v["containers"])
                .map(|c| {
                    let compose =
                        match (c["compose_project"].as_str(), c["compose_service"].as_str()) {
                            (Some(p), Some(sv)) => sanitize(&format!("{p}/{sv}")),
                            _ => "-".into(),
                        };
                    let networks = c["networks"]
                        .as_object()
                        .map(|m| {
                            m.iter()
                                .map(|(n, ip)| {
                                    sanitize(&format!("{n} {}", ip.as_str().unwrap_or("-")))
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    let routing = match (c["opted_in"].as_bool(), c["state"].as_str()) {
                        (Some(true), Some("routed")) => "routed by labels",
                        (Some(true), Some("refused")) => "labels refused",
                        (Some(true), _) => "opted in",
                        _ => "not exposed",
                    };
                    vec![
                        s(&c["name"]),
                        compose,
                        networks,
                        list(&c["ports"]),
                        routing.into(),
                    ]
                })
                .collect(),
        },
        Screen::Diagnostics => {
            let mut rows: Vec<Vec<String>> = arr(&v["report"]["findings"])
                .map(|f| {
                    vec![
                        s(&f["severity"]),
                        s(&f["id"]),
                        s(&f["subject"]),
                        s(&f["title"]),
                    ]
                })
                .collect();
            // What needs attention first; the report's order within a level.
            rows.sort_by_key(|r| table::severity_rank(&r[0]));
            Rows {
                head: vec!["SEVERITY", "CHECK", "SUBJECT", "FINDING"],
                rows,
            }
        }
        Screen::Settings => {
            let mut rows = Vec::new();
            for k in [
                "panel_version",
                "installed_version",
                "managed",
                "sources",
                "status",
            ] {
                if let Some(x) = v["system"].get(k).filter(|x| !x.is_null()) {
                    let value = if x.is_boolean() { yes_no(x) } else { s(x) };
                    rows.push(vec!["system".into(), words(k), value]);
                }
            }
            for m in arr(&v["modules"]["modules"]) {
                let state = ["state", "enabled"]
                    .iter()
                    .find_map(|k| m.get(*k).filter(|x| !x.is_null()))
                    .map_or("-".into(), s);
                rows.push(vec!["module".into(), words(&s(&m["id"])), words(&state)]);
            }
            for u in arr(&v["users"]) {
                let mut state = s(&u["role"]);
                if u["disabled"].as_bool() == Some(true) {
                    state.push_str(", disabled");
                }
                if u["mfa_enabled"].as_bool() != Some(true) {
                    state.push_str(", no second factor");
                }
                rows.push(vec!["user".into(), s(&u["email"]), state]);
            }
            for t in arr(&v["tokens"]) {
                let state = if !t["revoked_at"].is_null() {
                    "revoked".into()
                } else {
                    format!(
                        "expires {} UTC · {}",
                        when(&t["expires_at"]),
                        list(&t["scopes"])
                    )
                };
                rows.push(vec!["token".into(), s(&t["name"]), state]);
            }
            Rows {
                head: vec!["SECTION", "NAME", "VALUE"],
                rows,
            }
        }
        Screen::Nodes => nodes_rows(v, unix_now()),
        Screen::Sites => sites_rows(v),
        Screen::Inspector => inspector_rows(v),
        Screen::Cache | Screen::Overview => Rows {
            head: vec!["NAME", "VALUE"],
            rows: flatten("", v),
        },
    }
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// The certificates the gateway serves, from its status: files plus the
/// managed (ACME) ones already issued; the status's `certificates` counts
/// only files, so on a server that uses ACME alone it reads 0.
fn certificate_summary(status: &Value) -> Option<String> {
    let files = status["certificates"].as_u64();
    let acme: Vec<&Value> = arr(&status["acme"]).collect();
    if files.is_none() && acme.is_empty() {
        return None;
    }
    let files = files.unwrap_or(0);
    let managed = acme.iter().filter(|a| a["state"] == "valid").count() as u64;
    let waiting = acme.len() as u64 - managed;
    let mut parts = Vec::new();
    if files > 0 {
        parts.push(format!("{files} from files"));
    }
    if managed > 0 {
        parts.push(format!("{managed} managed (ACME)"));
    }
    if waiting > 0 {
        parts.push(format!("{waiting} not issued yet"));
    }
    let total = files + managed;
    // Files alone need no breakdown.
    Some(if managed == 0 && waiting == 0 {
        total.to_string()
    } else {
        format!("{total} · {}", parts.join(", "))
    })
}

/// The middlewares a route sets, by name, in the document's order.
fn middleware_names(m: &Value) -> String {
    let names: Vec<String> = m
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, x)| match x {
            Value::Null | Value::Bool(false) => false,
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
            _ => true,
        })
        .map(|(k, _)| sanitize(k))
        .collect();
    if names.is_empty() {
        "-".into()
    } else {
        names.join(", ")
    }
}

/// Rates between the reading and the one before it (`previous`, kept by
/// the app), totals and p95 since the gateway started. A counter that went
/// down means a restart: no rate rather than a negative one.
fn traffic_rows(v: &Value) -> Rows {
    if v["live"] == true {
        return live_traffic_rows(v);
    }
    let seconds = match (v["at_ms"].as_u64(), v["previous"]["at_ms"].as_u64()) {
        (Some(now), Some(then)) if now > then => Some((now - then) as f64 / 1000.0),
        _ => None,
    };
    let before = |route: &str| arr(&v["previous"]["routes"]).find(|r| r["route"] == route);
    let n = |x: &Value| x.as_u64().unwrap_or(0);
    let ms = |x: &Value| x.as_f64().map_or("-".to_owned(), |m| format!("{m:.1} ms"));
    Rows {
        head: vec!["ROUTE", "REQ/S", "5XX/S", "P50", "P95", "TOTAL", "5XX"],
        rows: arr(&v["routes"])
            .map(|r| {
                let rate = |cur: u64, old: Option<u64>| match (seconds, old) {
                    (Some(sec), Some(o)) if cur >= o => format!("{:.2}", (cur - o) as f64 / sec),
                    _ => "-".to_owned(),
                };
                let p = before(r["route"].as_str().unwrap_or(""));
                vec![
                    sanitize(ployrix_gateway_admin::traffic::shown_route(r)),
                    rate(n(&r["total"]), p.map(|p| n(&p["total"]))),
                    rate(
                        n(&r["requests"]["5xx"]),
                        p.map(|p| n(&p["requests"]["5xx"])),
                    ),
                    ms(&r["p50_ms"]),
                    ms(&r["p95_ms"]),
                    n(&r["total"]).to_string(),
                    n(&r["requests"]["5xx"]).to_string(),
                ]
            })
            .collect(),
    }
}

/// Rows of a reading from the panel's live stream: the panel computed the
/// rates and the interval's quantiles; a rate it could not compute (first
/// reading, a new route, a restart) is `null` and shown as `-`.
fn live_traffic_rows(v: &Value) -> Rows {
    let ms = |x: &Value| x.as_f64().map_or("-".to_owned(), |m| format!("{m:.1} ms"));
    Rows {
        head: vec!["ROUTE", "REQ/S", "5XX/S", "P50", "P95", "TOTAL", "5XX"],
        rows: arr(&v["routes"])
            .map(|r| {
                let rps = r["rps"].as_f64();
                vec![
                    sanitize(ployrix_gateway_admin::traffic::shown_route(r)),
                    rps.map_or("-".to_owned(), |x| format!("{x:.2}")),
                    match (rps, r["by_class"]["5xx"].as_f64()) {
                        (Some(_), Some(x)) => format!("{x:.2}"),
                        (Some(_), None) => "0.00".to_owned(),
                        (None, _) => "-".to_owned(),
                    },
                    ms(&r["p50_ms"]),
                    ms(&r["p95_ms"]),
                    r["total"].as_u64().unwrap_or(0).to_string(),
                    r["five_xx"].as_u64().unwrap_or(0).to_string(),
                ]
            })
            .collect(),
    }
}

/// An API identifier as words: `not_managed` → `not managed`.
fn words(x: &str) -> String {
    x.replace('_', " ")
}

fn yes_no(v: &Value) -> String {
    match v.as_bool() {
        Some(true) => "yes".into(),
        Some(false) => "no".into(),
        None => "-".into(),
    }
}

/// Nodes from `GET /nodes`, then pending invites (name, address, expiry:
/// the answer never holds their codes, and nothing else is read from it).
fn nodes_rows(v: &Value, now: u64) -> Rows {
    let now = i128::from(now);
    let mut rows: Vec<Vec<String>> = arr(&v["nodes"])
        .map(|n| {
            let remote = n["kind"] == "remote";
            let days = match n["cert_not_after"].as_i64() {
                Some(t) if remote => ((i128::from(t) - now) / 86_400).to_string(),
                _ => "-".into(),
            };
            let mut problem: Vec<String> = n["error"].as_str().map(sanitize).into_iter().collect();
            problem.extend(arr(&n["warnings"]).filter_map(Value::as_str).map(sanitize));
            if n["reachable"] == true && n["ready"] == false {
                problem.insert(0, "not ready".into());
            }
            vec![
                s(&n["name"]),
                s(&n["kind"]),
                s(&n["address"]),
                yes_no(&n["reachable"]),
                yes_no(&n["in_sync"]),
                s(&n["revision"]),
                days,
                problem.join(" · "),
            ]
        })
        .collect();
    rows.extend(arr(&v["invites"]).map(|i| {
        let left = i["expires_at"]
            .as_i64()
            .map(|t| i128::from(t) - now)
            .map_or("-".into(), |left| {
                if left <= 0 {
                    "invite expired".into()
                } else {
                    format!("invite expires in {} min", left.div_euclid(60).max(1))
                }
            });
        vec![
            s(&i["name"]),
            "invite".into(),
            s(&i["address"]),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            left,
        ]
    }));
    Rows {
        head: vec![
            "NODE",
            "KIND",
            "ADDRESS",
            "REACHABLE",
            "IN SYNC",
            "REVISION",
            "CERT DAYS",
            "PROBLEM",
        ],
        rows,
    }
}

/// The routes of the configuration in `v["config"]` whose action serves
/// `root` (a `static` or `php` root), by id.
fn routes_serving<'a>(v: &'a Value, root: &str) -> impl Iterator<Item = &'a str> {
    arr(&v["config"]["document"]["routes"])
        .filter(move |r| !root.is_empty() && r["action"]["root"].as_str() == Some(root))
        .filter_map(|r| r["id"].as_str())
}

/// One row per release (newest first, as the API lists them), and one for
/// a site without releases. `SERVED BY` names the routes of the running
/// configuration; without it (a token that may not read it) the API's own
/// `served` flag is shown.
fn sites_rows(v: &Value) -> Rows {
    let have_config = v["config"]["document"].is_object();
    let mut rows = Vec::new();
    for site in arr(&v["sites"]["sites"]) {
        let name = s(&site["name"]);
        let releases: Vec<&Value> = arr(&site["releases"]).collect();
        if releases.is_empty() {
            rows.push(vec![
                name.clone(),
                "no release".into(),
                "-".into(),
                "-".into(),
                "-".into(),
                "-".into(),
            ]);
        }
        for r in releases {
            let root = r["root"].as_str().unwrap_or_default();
            let by: Vec<String> = routes_serving(v, root).map(sanitize).collect();
            let served = if have_config {
                if by.is_empty() {
                    "-".into()
                } else {
                    by.join(", ")
                }
            } else if r["served"] == true {
                "served".into()
            } else {
                "-".into()
            };
            rows.push(vec![
                name.clone(),
                s(&r["id"]),
                when(&r["created"]),
                s(&r["files"]),
                s(&r["bytes"]),
                served,
            ]);
        }
    }
    Rows {
        head: vec![
            "SITE",
            "RELEASE",
            "CREATED (UTC)",
            "FILES",
            "BYTES",
            "SERVED BY",
        ],
        rows,
    }
}

/// What a route of the inspector's answer does: action, target and
/// middlewares.
fn route_does(r: &Value) -> String {
    let mut out = s(&r["action"]);
    if !r["target"].is_null() {
        out.push_str(" → ");
        out.push_str(&s(&r["target"]));
    }
    match r["middlewares"].as_array() {
        Some(m) if !m.is_empty() => {
            out.push_str(" · ");
            out.push_str(&list(&r["middlewares"]));
        }
        _ => {}
    }
    out
}

/// What a route needs besides its host: prefix, methods, header and query
/// names (never values) and priority, as `route explain` prints them.
fn route_needs(r: &Value) -> String {
    let mut out = format!(
        "prefix {}{}",
        r["path_prefix"].as_str().map_or("/".into(), sanitize),
        match r["path_regex"].as_str() {
            Some(x) => format!(" matching {}", sanitize(x)),
            None if r["path_exact"] == true => " (exact)".to_owned(),
            None => String::new(),
        }
    );
    if r["methods"].as_array().is_some_and(|m| !m.is_empty()) {
        out.push_str(&format!(", methods {}", list(&r["methods"])));
    }
    if r["header_names"].as_array().is_some_and(|h| !h.is_empty()) {
        out.push_str(&format!(", headers {}", list(&r["header_names"])));
    }
    if r["query_names"].as_array().is_some_and(|q| !q.is_empty()) {
        out.push_str(&format!(", query {}", list(&r["query_names"])));
    }
    out.push_str(&format!(", priority {}", s(&r["priority"])));
    out
}

/// The answer of `POST /inspect`: per listener the chosen route (or none),
/// then the other routes for the host that lost.
fn inspector_rows(v: &Value) -> Rows {
    let mut rows = Vec::new();
    for l in arr(&v["listeners"]) {
        let name = s(&l["listener"]);
        let raw = match l["protocol"].as_str() {
            Some("tcp") => Some(("tcp", "routes by TLS server name")),
            Some("udp") => Some(("udp", "one route for every datagram")),
            _ => None,
        };
        if let Some((protocol, does)) = raw {
            rows.push(vec![
                name,
                protocol.into(),
                "-".into(),
                does.into(),
                String::new(),
            ]);
            continue;
        }
        match (l["chosen"].as_object(), l["route"].as_str()) {
            (Some(_), _) => rows.push(vec![
                name.clone(),
                "chosen".into(),
                s(&l["chosen"]["id"]),
                route_does(&l["chosen"]),
                route_needs(&l["chosen"]),
            ]),
            (None, Some(id)) => rows.push(vec![
                name.clone(),
                "chosen".into(),
                sanitize(id),
                "-".into(),
                String::new(),
            ]),
            (None, None) => rows.push(vec![
                name.clone(),
                "none".into(),
                "-".into(),
                "no route (404)".into(),
                String::new(),
            ]),
        }
        for r in arr(&l["candidates"]).filter(|r| r["chosen"] != true) {
            rows.push(vec![
                name.clone(),
                "rival".into(),
                s(&r["id"]),
                route_does(r),
                route_needs(r),
            ]);
        }
    }
    Rows {
        head: vec!["LISTENER", "PICK", "ROUTE", "DOES", "NEEDS"],
        rows,
    }
}

/// Lines shown above a screen's table: what does not fit in rows, and
/// sections the token may not read.
pub fn summary(screen: Screen, v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let forbidden = |key: &str, out: &mut Vec<String>| {
        if let Some(e) = v[key]["error"].as_str() {
            out.push(format!("{key}: {}", sanitize(e)));
        }
    };
    match screen {
        Screen::Security => {
            let checks: Vec<&Value> = arr(&v["posture"]["checks"]).collect();
            let open: Vec<&&Value> = checks.iter().filter(|c| c["level"] != "ok").collect();
            if !checks.is_empty() {
                out.push(if open.is_empty() {
                    format!("Panel posture: all {} checks ok", checks.len())
                } else {
                    format!("Panel posture: {} to look at", open.len())
                });
            }
            for c in open {
                out.push(format!(
                    "  {} {} {}: {}",
                    s(&c["level"]),
                    s(&c["id"]),
                    s(&c["title"]),
                    s(&c["detail"])
                ));
            }
            forbidden("posture", &mut out);
            let w = &v["waf"];
            if w.get("error").is_none() && !w.is_null() {
                out.push(format!(
                    "WAF module {} · managed: {} · routes: {} block, {} detect, {} off · sync: {}",
                    if w["module_enabled"].as_bool() == Some(true) {
                        "on"
                    } else {
                        "off"
                    },
                    yes_no(&w["managed"]),
                    s(&w["routes"]["block"]),
                    s(&w["routes"]["detect"]),
                    s(&w["routes"]["off"]),
                    words(&s(&w["sync"]["state"])),
                ));
            }
            forbidden("waf", &mut out);
            forbidden("audit", &mut out);
        }
        Screen::Topology => out.push(topology::note(v)),
        Screen::Traffic if v["live"] == true => {
            out.push(if v["interval_ms"].is_null() {
                "Live from the panel's stream: first reading; rates from the next one (2 s).".into()
            } else {
                "Live from the panel's stream: rates and P50/P95 over the last interval (2 s). none: no route matched.".into()
            });
        }
        Screen::Traffic => {
            out.push(if v["previous"].is_null() {
                "Counters since the gateway started; rates appear after the next reading (5 s).".into()
            } else {
                "Rates over the last reading; P50/P95 since the gateway started. none: no route matched.".into()
            });
        }
        Screen::Diagnostics => {
            let findings: Vec<&Value> = arr(&v["report"]["findings"]).collect();
            let mut counts = Vec::new();
            for level in ["critical", "warning", "recommendation", "unknown", "passed"] {
                let n = findings.iter().filter(|f| f["severity"] == level).count();
                if n > 0 {
                    counts.push(format!("{n} {level}"));
                }
            }
            out.push(format!(
                "Doctor on version {}: {} · r runs it again",
                s(&v["version"]),
                if counts.is_empty() {
                    "no findings".to_owned()
                } else {
                    counts.join(" · ")
                }
            ));
        }
        Screen::Middleware => {
            for set in arr(&v["sets"]["sets"]) {
                let used = match set["used_by"].as_array() {
                    Some(a) if !a.is_empty() => list(&set["used_by"]),
                    Some(_) => "no route".into(),
                    None => "gateway unreachable".into(),
                };
                out.push(format!(
                    "set {}: {} · carried by {used}",
                    s(&set["name"]),
                    middleware_names(&set["middlewares"]),
                ));
            }
            forbidden("config", &mut out);
            forbidden("sets", &mut out);
        }
        Screen::Settings => {
            for k in ["system", "modules", "users", "tokens"] {
                forbidden(k, &mut out);
            }
        }
        Screen::Containers => {
            if v["enabled"] == false {
                out.push("Docker discovery is off: the gateway runs without --docker.".into());
            } else {
                if v["connected"] == false {
                    out.push("The gateway cannot reach Docker; the last list is shown.".into());
                }
                if let Some(e) = v["last_error"].as_str() {
                    out.push(format!("Docker: {}", sanitize(e)));
                }
                out.push("Listing exposes nothing: a routes a domain to the selected container; l writes labels.".into());
            }
        }
        Screen::Nodes => {
            let nodes: Vec<&Value> = arr(&v["nodes"]).collect();
            if nodes.is_empty() {
                out.push("No further nodes: the panel feeds its primary gateway only.".into());
            } else {
                out.push(format!(
                    "Running version {} · {} of {} node(s) in sync",
                    s(&v["version"]),
                    nodes.iter().filter(|n| n["in_sync"] == true).count(),
                    nodes.len()
                ));
                out.push("s syncs drifted nodes (after a yes).".into());
            }
            out.push(
                "i invites a remote node, x removes one or withdraws an invite (the API decides who may; also ployrix-gateway-admin node invite|remove).".into(),
            );
        }
        Screen::Sites => {
            let sites = &v["sites"];
            if sites["enabled"] == false {
                out.push("Static sites are off. On the server: sudo ployrix-gateway-installer site-uploads --on".into());
            } else if sites.get("error").is_none() && !sites.is_null() {
                let mib = |x: &Value| x.as_u64().map_or("-".into(), |b| (b >> 20).to_string());
                let l = &sites["limits"];
                out.push(format!(
                    "Limits: archive {} MiB, unpacked {} MiB, {} entries, {} releases per site",
                    mib(&l["archive_bytes"]),
                    mib(&l["unpacked_bytes"]),
                    s(&l["entries"]),
                    s(&l["releases"]),
                ));
                out.push("s serves the selected release on a route (previewed first) · c creates a site · u uploads an archive · x deletes a release".into());
            }
            forbidden("sites", &mut out);
            forbidden("config", &mut out);
        }
        Screen::Inspector => {
            out.push(format!(
                "{} {}{} · generation {}",
                s(&v["method"]),
                s(&v["host"]),
                s(&v["path"]),
                s(&v["generation"])
            ));
            for l in arr(&v["listeners"]).filter(|l| l["acme_challenge"] == true) {
                out.push(format!(
                    "{}: answered by the ACME HTTP-01 responder before routing",
                    s(&l["listener"])
                ));
            }
            out.push("i asks another question · r asks this one again".into());
        }
        _ => {}
    }
    out
}

/// Fields of the route form, in order (indexes in [`build::rf`]).
pub const ROUTE_FIELDS: [&str; 18] = [
    "ID",
    "Hosts (comma-separated)",
    "Path prefix",
    "Upstream (forward)",
    "Tenant",
    "Listeners (comma-separated)",
    "Action: forward, static, redirect_https, redirect or respond",
    "Document root (static or php; a folder on the server)",
    "Status (redirect_https: empty is 308; redirect: empty is 302; respond: required, not 3xx)",
    "Redirect to (redirect: an absolute https:// or http:// URL)",
    "Keep the query string on the redirect: yes or no",
    "Retry attempts, 2-5 (empty: no retries)",
    "Retry on: connect, timeout=<ms>, statuses (e.g. connect, 502, 503)",
    "Mirror upstream (empty: no mirror)",
    "Mirror share of requests, 1-100 %",
    "Rate limit: average, burst[, period s] (empty: none)",
    "WAF: off, detect or block",
    "Response headers: Name: value | Name: value",
];

/// Choices of the route form, field by field.
fn route_choices(doc: &Value) -> Vec<Vec<String>> {
    let ids = |k: &str| -> Vec<String> {
        arr(&doc[k])
            .filter_map(|x| x["id"].as_str())
            .map(str::to_owned)
            .collect()
    };
    let mut c = vec![Vec::new(); ROUTE_FIELDS.len()];
    c[rf::UPSTREAM] = ids("upstreams");
    c[rf::ACTION] = build::ROUTE_ACTIONS.map(String::from).to_vec();
    c[rf::KEEP_QUERY] = ["no", "yes"].map(String::from).to_vec();
    c[rf::MIRROR] = ids("upstreams");
    c[rf::WAF] = ["off", "detect", "block"].map(String::from).to_vec();
    c
}

fn csv(x: &str) -> Value {
    Value::Array(
        x.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Value::String(p.to_owned()))
            .collect(),
    )
}

fn joined(v: &Value) -> String {
    arr(v)
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Form values for route `id` of `doc`, or for a new route (tenant and
/// listeners taken from the first route, as a starting point; never from the
/// panel's own, which would lead a new site to the panel).
pub fn route_form(doc: &Value, id: Option<&str>) -> Option<Vec<(&'static str, String)>> {
    let route = match id {
        Some(id) => Some(arr(&doc["routes"]).find(|r| r["id"] == id)?),
        None => None,
    };
    let values: [String; 6] = match id {
        Some(id) => {
            let r = route?;
            [
                id.to_owned(),
                joined(&r["hosts"]),
                r["path_prefix"].as_str().unwrap_or("/").to_owned(),
                if r["action"]["type"] == "forward" {
                    r["action"]["upstream"].as_str().unwrap_or("").to_owned()
                } else {
                    String::new()
                },
                r["tenant"].as_str().unwrap_or("").to_owned(),
                joined(&r["listeners"]),
            ]
        }
        None => {
            let first = arr(&doc["routes"]).find(|r| r["tenant"] != "system");
            let tenant = first.and_then(|r| r["tenant"].as_str());
            [
                String::new(),
                String::new(),
                "/".into(),
                site_upstreams(doc).next().unwrap_or("").to_owned(),
                tenant
                    .unwrap_or_else(|| build::first_tenant(doc))
                    .to_owned(),
                first.map_or_else(|| web_listeners(doc), |r| joined(&r["listeners"])),
            ]
        }
    };
    Some(
        ROUTE_FIELDS
            .iter()
            .copied()
            .zip(values.into_iter().chain(build::route_extra_values(route)))
            .collect(),
    )
}

/// The names of the listeners that take HTTP requests.
fn web_listeners(doc: &Value) -> String {
    arr(&doc["listeners"])
        .filter(|l| l["protocol"] != "tcp" && l["protocol"] != "udp")
        .filter_map(|l| l["name"].as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The document with route `original` changed to the form's values, or
/// with the form's route added (`original` `None`). Only what the form
/// shows changes; everything else in the route (other middlewares and
/// policy settings, header and method matches, rewrite) is kept, and an
/// action kind the form does not build (php, ai) is kept as it is. The API
/// validates the result; this only refuses what cannot be built (no ID, a
/// taken ID, a missing route, a value that is not a number, a value the
/// chosen action has no use for).
pub fn with_route(
    doc: &Value,
    original: Option<&str>,
    fields: &[(&'static str, String)],
) -> Result<Value, String> {
    let get = |i: usize| fields.get(i).map_or("", |(_, v)| v.trim());
    let id = get(0);
    if id.is_empty() {
        return Err("the route needs an ID".into());
    }
    let showed = route_form(doc, original).unwrap_or_default();
    let mut doc = doc.clone();
    if !doc.is_object() {
        return Err("no configuration to change; apply one first".into());
    }
    if doc.get("routes").is_none() {
        doc["routes"] = json!([]);
    }
    let routes = doc["routes"]
        .as_array_mut()
        .ok_or("the configuration's routes are not a list")?;
    if routes.iter().any(|r| r["id"] == id && Some(id) != original) {
        return Err(format!("a route {id} exists already"));
    }
    let pos = match original {
        Some(o) => Some(
            routes
                .iter()
                .position(|r| r["id"] == o)
                .ok_or_else(|| format!("route {o} is no longer in the configuration; refresh"))?,
        ),
        None => None,
    };
    let mut route = pos.map_or_else(|| json!({}), |i| routes[i].clone());
    route["id"] = json!(id);
    route["hosts"] = csv(get(1));
    route["path_prefix"] = json!(if get(2).is_empty() { "/" } else { get(2) });
    build::apply_action(&mut route, fields, pos.is_none())?;
    build::refuse_unused(&showed, fields)?;
    build::apply_route_policies(&mut route, fields)?;
    route["tenant"] = json!(get(4));
    route["listeners"] = csv(get(5));
    match pos {
        Some(i) => routes[i] = route,
        None => routes.push(route),
    }
    Ok(doc)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One word for a certificate of the inventory: a problem or ACME failure
/// first, then expired, then a pending reorder from a changed ACME
/// directory, then under 14 days, then the ACME state.
pub fn certificate_state(c: &Value, now: u64) -> &'static str {
    if c["problem"].is_string() || c["acme_state"] == "failing" {
        return "problem";
    }
    match c["certificate"]["not_after_unix"].as_u64() {
        Some(t) if t <= now => "expired",
        Some(_) if c["acme_state"] == "reorder_pending" => "reorder pending",
        Some(t) if t - now < 14 * 86_400 => "expiring",
        Some(_) => "ok",
        None if c["acme_state"] == "pending" => "pending",
        None => "unknown",
    }
}

/// Fields of the certificate import form, in order.
pub const IMPORT_FIELDS: [&str; 5] = [
    "Name",
    "Certificate file (PEM, absolute path)",
    "Key file (PEM, absolute path)",
    "Hosts (comma-separated; empty: every name in the certificate)",
    "Default certificate: yes or no",
];

/// Fields of the cache purge form.
pub const PURGE_FIELDS: [&str; 6] = [
    "Tenant",
    "Host (empty: every host of the tenant)",
    "URLs (comma-separated)",
    "Tags (comma-separated)",
    "Everything: yes or no",
    "Soft (keep serving while refreshing): yes or no",
];

/// Fields of the middleware set forms.
pub const SET_FIELDS: [&str; 2] = ["Set", "Routes (comma-separated)"];

fn yes(x: &str) -> Result<bool, String> {
    match x.trim().to_ascii_lowercase().as_str() {
        "yes" | "y" => Ok(true),
        "no" | "n" | "" => Ok(false),
        other => Err(format!("answer yes or no, not {}", sanitize(other))),
    }
}

/// A set name, by the API's own rule: nothing else reaches the URL path.
fn set_name(x: &str) -> Result<String, String> {
    let n = x.trim();
    if !ployrix_gateway_config::is_valid_id(n) {
        return Err(
            "a set name: lower-case letters, digits, '.', '_' and '-', starting with a letter or digit"
                .into(),
        );
    }
    Ok(n.to_owned())
}

/// The confirmation for a purge form: exactly one of URLs, tags or
/// everything, as on the command line.
fn purge_confirm(fields: &[(&'static str, String)]) -> Result<Confirm, String> {
    let tenant = fields[0].1.trim();
    if tenant.is_empty() {
        return Err("the tenant is required".into());
    }
    let host = fields[1].1.trim();
    let (urls, tags) = (csv(&fields[2].1), csv(&fields[3].1));
    let (all, soft) = (yes(&fields[4].1)?, yes(&fields[5].1)?);
    let n_urls = urls.as_array().map_or(0, Vec::len);
    let n_tags = tags.as_array().map_or(0, Vec::len);
    let kinds = usize::from(all) + usize::from(n_urls > 0) + usize::from(n_tags > 0);
    if kinds != 1 {
        return Err("give URLs, tags, or yes for everything (one of them)".into());
    }
    if n_urls > 0 && host.is_empty() {
        return Err("URLs need the host".into());
    }
    if all && soft {
        return Err("a soft purge names URLs or tags, not everything".into());
    }
    let what = if all {
        format!(
            "every cached page of {}",
            if host.is_empty() {
                format!("tenant {}", sanitize(tenant))
            } else {
                sanitize(host)
            }
        )
    } else if n_urls > 0 {
        format!("{n_urls} URL(s)")
    } else {
        format!("{n_tags} tag(s)")
    };
    Ok(Confirm {
        changes: Vec::new(),
        scroll: 0,
        title: format!("Purge {what}?"),
        lines: vec![
            if soft {
                "Soft: the pages stay served while they refresh.".into()
            } else {
                "The next request for each page goes to the upstream.".into()
            },
            "Nothing in the configuration changes.".into(),
        ],
        pending: Pending::Call {
            method: Method::POST,
            path: "/api/v1/cache/purge".into(),
            body: Some(json!({
                "tenant": tenant,
                "host": if host.is_empty() { Value::Null } else { json!(host) },
                "all": all, "urls": urls, "tags": tags, "soft": soft,
            })),
            doing: "purging…".into(),
            done: format!("purge of {what} requested"),
        },
        base: None,
    })
}

fn set_delete_confirm(fields: &[(&'static str, String)]) -> Result<Confirm, String> {
    let name = set_name(&fields[0].1)?;
    Ok(Confirm {
        changes: Vec::new(),
        scroll: 0,
        title: format!("Delete middleware set {name}?"),
        lines: vec![
            "The set goes; routes keep the middlewares they carry.".into(),
            "This cannot be undone from here.".into(),
        ],
        pending: Pending::Call {
            method: Method::DELETE,
            path: format!("/api/v1/middleware-sets/{name}"),
            body: None,
            doing: format!("deleting set {name}…"),
            done: format!("deleted middleware set {name}"),
        },
        base: None,
    })
}

fn set_plan_request(fields: &[(&'static str, String)]) -> Result<(String, Vec<String>), String> {
    let name = set_name(&fields[0].1)?;
    let routes: Vec<String> = fields[1]
        .1
        .split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(str::to_owned)
        .collect();
    if routes.is_empty() {
        return Err("name at least one route".into());
    }
    Ok((name, routes))
}

/// The confirmation for a Doctor fix: each edit with its before and after.
fn doctor_confirm(base: i64, id: &str, subject: &str, answer: &Value) -> Result<Confirm, String> {
    let plan = &answer["plan"];
    if plan["valid"] != true {
        let why: Vec<String> = arr(&plan["errors"])
            .filter_map(Value::as_str)
            .map(sanitize)
            .collect();
        return Err(format!("the fix would not validate: {}", why.join("; ")));
    }
    let digest = answer["digest"].as_str().ok_or("Doctor gave no digest")?;
    let show = |v: &Value| match v {
        Value::Null => "(default)".to_owned(),
        other => sanitize_all(&spaced(other)),
    };
    let mut lines: Vec<String> = arr(&plan["edits"])
        .map(|e| {
            format!(
                "~ {}: {} → {}",
                sanitize(e["pointer"].as_str().unwrap_or("")),
                show(&e["before"]),
                show(&e["after"])
            )
        })
        .collect();
    if lines.is_empty() {
        return Err("Doctor proposes no change for this finding".into());
    }
    lines.push(String::new());
    lines.push(format!(
        "Applied as a new version on top of version {base}."
    ));
    Ok(Confirm {
        changes: Vec::new(),
        scroll: 0,
        title: format!(
            "Apply Doctor's fix for {} on {}?",
            sanitize(id),
            sanitize(subject)
        ),
        lines,
        pending: Pending::Call {
            method: Method::POST,
            path: "/api/v1/doctor/apply".into(),
            body: Some(json!({"base": base, "id": id, "subject": subject,
                              "digest": digest, "confirm": true})),
            doing: "applying the fix…".into(),
            done: format!("Doctor fix for {} applied", sanitize(id)),
        },
        base: Some(base),
    })
}

/// Largest certificate or key file the import form reads.
pub const MAX_IMPORT_FILE: u64 = 64 * 1024;

/// What the import form asks the worker to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportFiles {
    pub name: String,
    pub cert_file: std::path::PathBuf,
    pub key_file: std::path::PathBuf,
    pub hosts: Option<Vec<String>>,
    pub default: bool,
}

pub fn import_files(fields: &[(&'static str, String)]) -> Result<ImportFiles, String> {
    let get = |i: usize| fields.get(i).map_or("", |(_, v)| v.trim());
    if get(0).is_empty() {
        return Err("give the certificate a name".into());
    }
    let path = |i: usize, what: &str| {
        let p = std::path::PathBuf::from(get(i));
        if p.is_absolute() {
            Ok(p)
        } else {
            Err(format!("the {what} file needs an absolute path"))
        }
    };
    let hosts: Vec<String> = get(3)
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(ImportFiles {
        name: get(0).to_owned(),
        cert_file: path(1, "certificate")?,
        key_file: path(2, "key")?,
        hosts: (!hosts.is_empty()).then_some(hosts),
        default: match get(4).to_ascii_lowercase().as_str() {
            "yes" | "y" => true,
            "no" | "n" | "" => false,
            other => return Err(format!("default {other:?}: yes or no")),
        },
    })
}

/// Reads a PEM file of at most [`MAX_IMPORT_FILE`] bytes, as a regular file.
fn read_pem(path: &std::path::Path) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut out = zeroize::Zeroizing::new(String::new());
    f.take(MAX_IMPORT_FILE + 1)
        .read_to_string(&mut out)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if out.len() as u64 > MAX_IMPORT_FILE {
        return Err(format!(
            "{} is larger than {MAX_IMPORT_FILE} bytes",
            path.display()
        ));
    }
    Ok(out)
}

/// The questions about a domain, by what each asks. The forms put first what
/// every domain needs; a question left out counts as not answered.
pub mod df {
    pub const DOMAIN: &str = "Domain";
    pub const TARGET: &str = "Where it runs: 10.0.0.5:8080, 3000 on this machine, or a folder";
    pub const UPSTREAM: &str = "… or an upstream that is there already";
    pub const HTTPS: &str = "HTTPS: yes or no";
    pub const CANONICAL: &str = "Served at: auto (as typed, www. leads to it), www, apex or none";
    pub const STATUS: &str = "Redirect status: 301, 302, 307 or 308";
    pub const REDIRECT: &str =
        "Or redirect to another website: new.example, or the URL of one page";
    pub const KEEP: &str = "That redirect keeps: path (the same page there), query or none";
}

/// The answer to the question `label`.
fn answer<'a>(fields: &'a [(&'static str, String)], label: &str) -> &'a str {
    let field = fields.iter().find(|(l, _)| *l == label);
    field.map_or("", |(_, v)| v.trim())
}

fn asked_domain<'a>(fields: &'a [(&'static str, String)]) -> Result<&'a str, String> {
    match answer(fields, df::DOMAIN) {
        "" => Err("give the domain, such as shop.example.com".into()),
        domain => Ok(domain),
    }
}

/// Fields the wizard has besides while automatic certificates are not set
/// up: the first domain with HTTPS turns them on.
pub const ACME_FIELDS: [&str; 2] = [
    "Agree to Let's Encrypt's terms (letsencrypt.org/repository): yes or no",
    "E-mail address for Let's Encrypt (may be empty)",
];

/// The upstreams a new domain may lead to: all but the panel's own.
fn site_upstreams(doc: &Value) -> impl Iterator<Item = &str> {
    arr(&doc["upstreams"])
        .filter(|u| u["tenant"] != "system")
        .filter_map(|u| u["id"].as_str())
}

/// The `POST /domains/plan` request from the wizard's fields; the engine
/// and its checks are the API's (`admin::domains`).
pub fn domain_request(fields: &[(&'static str, String)]) -> Result<Value, String> {
    asked_domain(fields)?;
    let url = answer(fields, df::REDIRECT);
    if !url.is_empty() {
        // (An upstream may be there from an earlier look at the choices.)
        if !answer(fields, df::TARGET).is_empty() {
            return Err(
                "a new target or a redirect URL, not both: Ctrl-U clears the one you do not want"
                    .into(),
            );
        }
        let url = ployrix_gateway_admin::domains::website(url).map_err(|why| sanitize(&why))?;
        let mut request = domain_leading_to(fields, ("redirect_to", &url))?;
        match answer(fields, df::KEEP) {
            // (Not one page's, which has a path of its own.)
            "" | "path" => {}
            keep @ ("query" | "none") => request["keep"] = json!(keep),
            keep => return Err(format!("the redirect keeps {keep:?}: path, query or none")),
        }
        return Ok(request);
    }
    if !matches!(answer(fields, df::KEEP), "" | "path") {
        return Err("what the redirect keeps needs the website it leads to".into());
    }
    let to = match (answer(fields, df::UPSTREAM), answer(fields, df::TARGET)) {
        ("", "") => {
            return Err("say where it runs, such as 10.0.0.5:8080 or 3000".into());
        }
        (u, "") => ("upstream", u),
        ("", t) => ("target", t),
        _ => {
            return Err(
                "give a new address or an upstream, not both: Ctrl-U clears a field".into(),
            );
        }
    };
    domain_leading_to(fields, to)
}

/// The request for a domain that leads to `(field of the request, value)`.
fn domain_leading_to(
    fields: &[(&'static str, String)],
    (kind, place): (&str, &str),
) -> Result<Value, String> {
    let domain = asked_domain(fields)?;
    let canonical = match answer(fields, df::CANONICAL).to_ascii_lowercase().as_str() {
        "auto" | "" => "auto",
        "www" => "www",
        "apex" => "apex",
        "none" => "none",
        other => return Err(format!("name {other:?}: auto, www, apex or none")),
    };
    let https = match answer(fields, df::HTTPS).to_ascii_lowercase().as_str() {
        "yes" | "y" | "" => true,
        "no" | "n" => false,
        other => return Err(format!("HTTPS {other:?}: yes or no")),
    };
    let status: u16 = match answer(fields, df::STATUS) {
        "" => 308,
        x => x
            .parse()
            .map_err(|_| format!("status {x:?}: 301, 302, 307 or 308"))?,
    };
    let mut r = json!({"domain": domain, "canonical": canonical, "https": https,
                       "redirect_status": status, kind: place});
    // Without a yes the server says whether it is needed: a certificate may
    // be there already.
    if https && let Some(acme) = build::acme_answer(fields)? {
        r["acme"] = acme;
    }
    Ok(r)
}

/// Fields of the application preset form, in order (the route is the
/// selected one).
pub const APP_FIELDS: [&str; 5] = [
    "Application: wordpress, woocommerce, laravel, node, spa or static",
    "Document root (PHP, spa, static)",
    "PHP-FPM: unix:/run/php/fpm.sock or host:9000",
    "PHP-FPM's document root, when it differs",
    "Upstream (node; empty keeps the route's)",
];

/// The `POST /presets/plan` request from the preset form; the engine and
/// its checks are the API's (`admin::presets`).
pub fn app_request(route: &str, fields: &[(&'static str, String)]) -> Result<Value, String> {
    let get = |i: usize| fields.get(i).map_or("", |(_, v)| v.trim());
    let app = get(0).to_ascii_lowercase();
    if !matches!(
        app.as_str(),
        "wordpress" | "woocommerce" | "laravel" | "node" | "spa" | "static"
    ) {
        return Err(format!(
            "application {app:?}: wordpress, woocommerce, laravel, node, spa or static"
        ));
    }
    let mut r = json!({"route": route, "app": app});
    for (i, k) in [(1, "root"), (2, "fpm"), (3, "fpm_root"), (4, "upstream")] {
        if !get(i).is_empty() {
            r[k] = json!(get(i));
        }
    }
    Ok(r)
}

/// Fields of the Route Inspector's question, in order.
pub const INSPECT_FIELDS: [&str; 3] = ["Host", "Path", "Method"];

/// The `POST /inspect` question, shaped as `route explain` sends it
/// (`ployrix_gateway_admin::cli`); no header is asked here, so no header
/// value is ever typed into the terminal.
pub fn inspect_request(fields: &[(&'static str, String)]) -> Result<Value, String> {
    let get = |i: usize| fields.get(i).map_or("", |(_, v)| v.trim());
    let host = get(0);
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err("give the host the request is for, such as shop.example".into());
    }
    let path = match get(1) {
        "" => "/",
        p if p.starts_with('/') && !p.chars().any(char::is_whitespace) => p,
        _ => return Err("the path starts with / and has no spaces".into()),
    };
    let method = match get(2) {
        "" => "GET".to_owned(),
        m if m.len() <= 16 && m.chars().all(|c| c.is_ascii_alphabetic()) => m.to_ascii_uppercase(),
        _ => return Err("the method is a word such as GET or POST".into()),
    };
    Ok(json!({"host": host, "path": path, "method": method, "headers": {}}))
}

/// Fields of the serve form.
pub const SERVE_FIELDS: [&str; 1] = ["Route (its action becomes a static root at the release)"];

/// The document with route `route` serving folder `root`, built as
/// `site serve` builds it, and what to say of it. The API validates the result
/// before anything is offered.
pub fn with_site_served(
    doc: &Value,
    route: &str,
    root: &str,
) -> Result<(Value, Vec<String>), String> {
    if root.is_empty() {
        return Err("this release has no recorded folder; upload it again".into());
    }
    let mut want = doc.clone();
    let along = ployrix_gateway_admin::sites::serve_release(&mut want, route, root)?;
    let said = along.said(&want, route);
    Ok((want, said))
}

/// The confirmation for a sync: the nodes that do not run the version.
fn sync_confirm(v: &Value) -> Result<Confirm, String> {
    let nodes: Vec<&Value> = arr(&v["nodes"]).collect();
    if nodes.is_empty() {
        return Err("no nodes to sync: the panel feeds its primary gateway only".into());
    }
    let mut lines: Vec<String> = nodes
        .iter()
        .filter(|n| n["in_sync"] != true)
        .map(|n| {
            format!(
                "• {}: {} (runs {})",
                s(&n["name"]),
                if n["reachable"] == true {
                    "drift"
                } else {
                    "unreachable"
                },
                s(&n["revision"])
            )
        })
        .collect();
    if lines.is_empty() {
        lines.push("Every node reports the running version; a sync checks them again.".into());
    }
    lines.push(String::new());
    lines.push(format!(
        "The panel pushes version {} to each node that does not run it,",
        s(&v["version"])
    ));
    lines.push("one at a time, and stops at the first that fails.".into());
    Ok(Confirm {
        changes: Vec::new(),
        scroll: 0,
        title: "Sync the nodes?".into(),
        lines,
        pending: Pending::SyncNodes,
        base: None,
    })
}

/// One sentence from `POST /nodes/sync`'s steps.
pub fn sync_summary(answer: &Value) -> String {
    let steps: Vec<String> = arr(&answer["steps"])
        .map(|st| {
            let mut x = format!("{} {}", s(&st["name"]), s(&st["outcome"]));
            if let Some(e) = st["error"].as_str() {
                x.push_str(&format!(" ({})", sanitize(e)));
            }
            x
        })
        .collect();
    if steps.is_empty() {
        "sync: nothing to push (no version applied yet, or no node)".into()
    } else {
        format!("sync: {}", steps.join(", "))
    }
}

/// The document without route `id`.
pub fn without_route(doc: &Value, id: &str) -> Result<Value, String> {
    let mut doc = doc.clone();
    let routes = doc["routes"]
        .as_array_mut()
        .ok_or("the configuration has no routes")?;
    let before = routes.len();
    routes.retain(|r| r["id"] != id);
    if routes.len() == before {
        return Err(format!(
            "route {id} is no longer in the configuration; refresh"
        ));
    }
    Ok(doc)
}

/// Key/value rows of a JSON object, nested keys joined with dots, at most
/// 200 rows.
fn flatten(prefix: &str, v: &Value) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    fn go(prefix: &str, v: &Value, out: &mut Vec<Vec<String>>) {
        if out.len() >= 200 {
            return;
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = if prefix.is_empty() {
                        sanitize(k)
                    } else {
                        format!("{prefix}.{}", sanitize(k))
                    };
                    go(&p, x, out);
                }
            }
            Value::Array(a) if a.is_empty() => out.push(vec![prefix.to_owned(), "none".into()]),
            Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
                out.push(vec![prefix.to_owned(), list(v)]);
            }
            Value::Array(a) => out.push(vec![prefix.to_owned(), format!("{} items", a.len())]),
            other => out.push(vec![prefix.to_owned(), s(other)]),
        }
    }
    go(prefix, v, &mut out);
    out
}

/// Rows whose text contains every word of `filter` (case ignored).
pub fn filtered<'a>(rows: &'a [Vec<String>], filter: &str) -> Vec<&'a Vec<String>> {
    let words: Vec<String> = filter.split_whitespace().map(str::to_lowercase).collect();
    rows.iter()
        .filter(|r| {
            let text = r.join(" ").to_lowercase();
            words.iter().all(|w| text.contains(w))
        })
        .collect()
}

/// A command of the palette.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Go(Screen),
    Refresh,
    RollbackSelected,
    Undo,
    NewRoute,
    AddDomain,
    SetUpApp,
    EditRoute,
    OrderRoute,
    DeleteRoute,
    ImportCertificate,
    RenewCertificate,
    PurgeCache,
    ApplySet,
    DeleteSet,
    FixFinding,
    SyncNodes,
    ServeRelease,
    Inspect,
    /// Containers: route a domain to the selected container (no labels).
    RouteContainer,
    /// Containers: Docker labels and the Compose snippet.
    ContainerLabels,
    /// Routes or Middleware: add, change or remove one middleware.
    BuildMiddleware,
    /// The selected route, upstream or route's middlewares in `$EDITOR`.
    EditSelected,
    /// The whole configuration in `$EDITOR`.
    EditWhole,
    ExportConfig,
    ImportConfig,
    Migrate,
    NewUpstream,
    EditUpstream,
    DeleteUpstream,
    Canary,
    CreateSite,
    UploadRelease,
    DeleteRelease,
    InviteNode,
    RemoveNode,
    Quit,
}

pub fn commands() -> Vec<(String, Command)> {
    let mut v: Vec<(String, Command)> = Screen::ALL
        .iter()
        .map(|s| (format!("Go to {}", s.title()), Command::Go(*s)))
        .collect();
    v.push(("Refresh".into(), Command::Refresh));
    v.push((
        "Roll back to the selected version".into(),
        Command::RollbackSelected,
    ));
    v.push((
        "Undo the last change (roll back one version)".into(),
        Command::Undo,
    ));
    v.push(("New route".into(), Command::NewRoute));
    v.push(("Add a domain (wizard)".into(), Command::AddDomain));
    v.push((
        "Set up the selected route for an application".into(),
        Command::SetUpApp,
    ));
    v.push(("Edit the selected route".into(), Command::EditRoute));
    v.push((
        "Order the selected route's middlewares".into(),
        Command::OrderRoute,
    ));
    v.push(("Delete the selected route".into(), Command::DeleteRoute));
    v.push((
        "Import a certificate (PEM files)".into(),
        Command::ImportCertificate,
    ));
    v.push((
        "Renew the selected ACME certificate now".into(),
        Command::RenewCertificate,
    ));
    v.push(("Purge the cache".into(), Command::PurgeCache));
    v.push(("Apply a middleware set to routes".into(), Command::ApplySet));
    v.push(("Delete a middleware set".into(), Command::DeleteSet));
    v.push((
        "Fix the selected Doctor finding".into(),
        Command::FixFinding,
    ));
    v.push(("Sync drifted gateway nodes".into(), Command::SyncNodes));
    v.push((
        "Serve the selected site release on a route".into(),
        Command::ServeRelease,
    ));
    v.push((
        "Inspect which route a request gets".into(),
        Command::Inspect,
    ));
    for (name, c) in [
        (
            "Route a domain to the selected container (no labels)",
            Command::RouteContainer,
        ),
        (
            "Docker labels and Compose snippet for a container",
            Command::ContainerLabels,
        ),
        (
            "Add, change or remove a middleware of the selected route",
            Command::BuildMiddleware,
        ),
        (
            "Edit the selected route, upstream or middlewares in $EDITOR",
            Command::EditSelected,
        ),
        (
            "Edit the whole configuration in $EDITOR",
            Command::EditWhole,
        ),
        ("Export the configuration to a file", Command::ExportConfig),
        (
            "Import a configuration file (validated, previewed)",
            Command::ImportConfig,
        ),
        ("Migrate from nginx, Traefik or Caddy", Command::Migrate),
        ("New upstream", Command::NewUpstream),
        ("Edit the selected upstream", Command::EditUpstream),
        ("Delete the selected upstream", Command::DeleteUpstream),
        (
            "Canary rollout on the selected upstream (set, promote, abort)",
            Command::Canary,
        ),
        ("Create a static site", Command::CreateSite),
        (
            "Upload a site release from an archive",
            Command::UploadRelease,
        ),
        ("Delete the selected site release", Command::DeleteRelease),
        ("Invite a remote gateway node", Command::InviteNode),
        (
            "Remove the selected node or withdraw its invite",
            Command::RemoveNode,
        ),
    ] {
        v.push((name.into(), c));
    }
    v.push(("Quit".into(), Command::Quit));
    v
}

/// The screen `c` works on, and whether it is about the row selected there.
fn place(c: &Command) -> Option<(Screen, bool)> {
    Some(match c {
        Command::NewRoute | Command::AddDomain => (Screen::Routes, false),
        Command::SetUpApp
        | Command::EditRoute
        | Command::OrderRoute
        | Command::DeleteRoute
        | Command::BuildMiddleware => (Screen::Routes, true),
        Command::NewUpstream => (Screen::Upstreams, false),
        Command::EditUpstream | Command::DeleteUpstream | Command::Canary => {
            (Screen::Upstreams, true)
        }
        Command::ImportCertificate => (Screen::Certificates, false),
        Command::RenewCertificate => (Screen::Certificates, true),
        Command::PurgeCache => (Screen::Cache, false),
        Command::ApplySet | Command::DeleteSet => (Screen::Middleware, false),
        Command::FixFinding => (Screen::Diagnostics, true),
        Command::RollbackSelected => (Screen::History, true),
        Command::SyncNodes | Command::InviteNode => (Screen::Nodes, false),
        Command::RemoveNode => (Screen::Nodes, true),
        Command::CreateSite | Command::UploadRelease => (Screen::Sites, false),
        Command::ServeRelease | Command::DeleteRelease => (Screen::Sites, true),
        Command::RouteContainer => (Screen::Containers, true),
        Command::ContainerLabels => (Screen::Containers, false),
        // These work anywhere, or go where they belong by themselves.
        Command::Go(_)
        | Command::Refresh
        | Command::Undo
        | Command::Inspect
        | Command::EditSelected
        | Command::EditWhole
        | Command::ExportConfig
        | Command::ImportConfig
        | Command::Migrate
        | Command::Quit => return None,
    })
}

/// The key that runs `c` (on the screen it belongs to), for the palette.
fn shortcut(c: &Command) -> String {
    let k = match c {
        Command::Go(s) => return screen_key(idx(*s)).replace('·', ""),
        Command::Refresh => "r",
        Command::RollbackSelected => "R",
        Command::Undo => "Z",
        Command::NewRoute | Command::NewUpstream => "n",
        Command::AddDomain => "a",
        Command::SetUpApp => "p",
        Command::EditRoute | Command::EditUpstream => "e",
        Command::OrderRoute => "o",
        Command::DeleteRoute | Command::DeleteUpstream => "d",
        Command::ImportCertificate | Command::InviteNode | Command::Inspect => "i",
        Command::RenewCertificate => "n",
        Command::PurgeCache => "p",
        Command::ApplySet | Command::RouteContainer => "a",
        Command::DeleteSet | Command::DeleteRelease | Command::RemoveNode => "x",
        Command::FixFinding => "f",
        Command::SyncNodes | Command::ServeRelease => "s",
        Command::ContainerLabels => "l",
        Command::BuildMiddleware => "m",
        Command::EditSelected => "E",
        Command::Canary | Command::CreateSite => "c",
        Command::UploadRelease => "u",
        Command::Quit => "q",
        Command::EditWhole | Command::ExportConfig | Command::ImportConfig | Command::Migrate => "",
    };
    k.to_owned()
}

/// How well `query` matches `name` as a fuzzy subsequence (case
/// ignored): `None` if some letter of the query is missing; higher is
/// better, rewarding letters that follow each other and that start words.
pub fn fuzzy(query: &str, name: &str) -> Option<i32> {
    let q: Vec<char> = query
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .take(64)
        .collect();
    if q.is_empty() {
        return Some(0);
    }
    let n: Vec<char> = name
        .chars()
        .flat_map(char::to_lowercase)
        .take(200)
        .collect();
    // best[j]: the best score with the query so far ending on n[j]. Every
    // alignment is weighed, so "dmn" finds "Add a Domain" by its word
    // start rather than the first d it meets.
    let start = |j: usize| j == 0 || !n[j - 1].is_alphanumeric();
    let mut best: Vec<Option<i32>> = n
        .iter()
        .enumerate()
        .map(|(j, c)| {
            (*c == q[0]).then(|| {
                1 + if start(j) { 8 } else { 0 } - i32::try_from(j).unwrap_or(99).min(10) / 5
            })
        })
        .collect();
    for qc in &q[1..] {
        let mut next = vec![None; n.len()];
        let mut run: Option<(i32, usize)> = None; // best earlier score and where
        for j in 0..n.len() {
            if n[j] == *qc {
                let mut here: Option<i32> = None;
                if j > 0
                    && let Some(p) = best[j - 1]
                {
                    here = Some(p + 1 + 6 + if start(j) { 8 } else { 0 });
                }
                if let Some((p, at)) = run {
                    // Letters far apart (across words) weigh less than
                    // letters close together.
                    let gap = i32::try_from(j - at - 1).unwrap_or(99).min(20);
                    let v = p + 1 + if start(j) { 8 } else { 0 } - gap;
                    here = Some(here.map_or(v, |h| h.max(v)));
                }
                next[j] = here;
            }
            if let Some(p) = best[j]
                && run.is_none_or(|(r, _)| p >= r)
            {
                run = Some((p, j));
            }
        }
        best = next;
    }
    let top = best.into_iter().flatten().max()?;
    // Shorter names first among equal matches.
    Some(top * 100 - i32::try_from(n.len()).unwrap_or(100).min(99))
}

/// The panel's permissions the API asks for when `c` runs (every one of
/// them), as `GET /api/v1/auth/me` names them. Only a guide for the
/// palette: the API decides, and a few answers depend on what is changed
/// (an import that touches certificates also needs `certificates`).
pub fn needs(c: &Command) -> &'static [&'static str] {
    match c {
        Command::Go(_) | Command::Refresh | Command::Quit => &[],
        Command::Inspect | Command::ContainerLabels | Command::ExportConfig => &["read"],
        Command::ImportCertificate => &["config_write", "certificates"],
        Command::RenewCertificate => &["certificates"],
        // Inviting also needs an owner; the API says so if not.
        Command::InviteNode | Command::RemoveNode => &["settings"],
        Command::RollbackSelected
        | Command::Undo
        | Command::NewRoute
        | Command::AddDomain
        | Command::SetUpApp
        | Command::EditRoute
        | Command::OrderRoute
        | Command::DeleteRoute
        | Command::PurgeCache
        | Command::ApplySet
        | Command::DeleteSet
        | Command::FixFinding
        | Command::SyncNodes
        | Command::ServeRelease
        | Command::RouteContainer
        | Command::BuildMiddleware
        | Command::EditSelected
        | Command::EditWhole
        | Command::ImportConfig
        | Command::Migrate
        | Command::NewUpstream
        | Command::EditUpstream
        | Command::DeleteUpstream
        | Command::Canary
        | Command::CreateSite
        | Command::UploadRelease
        | Command::DeleteRelease => &["config_write"],
    }
}

/// The first permission `c` needs that `perms` lacks; none while the
/// permissions are not known.
pub fn lacking(c: &Command, perms: Option<&[String]>) -> Option<&'static str> {
    let perms = perms?;
    needs(c)
        .iter()
        .find(|n| !perms.iter().any(|p| p == *n))
        .copied()
}

/// One palette entry: its name, its command, and the permission it lacks
/// (shown disabled).
pub type Entry = (String, Command, Option<&'static str>);

/// The palette's entries for `query`, best match first; those the
/// credential may not run come after the others.
pub fn palette_matches(query: &str, perms: Option<&[String]>) -> Vec<Entry> {
    let mut v: Vec<(i32, usize, Entry)> = commands()
        .into_iter()
        .enumerate()
        .filter_map(|(i, (n, c))| {
            fuzzy(query, &n).map(|s| {
                let lack = lacking(&c, perms);
                (s, i, (n, c, lack))
            })
        })
        .collect();
    let ranked = !query.trim().is_empty();
    v.sort_by(|a, b| {
        a.2.2
            .is_some()
            .cmp(&b.2.2.is_some())
            .then(if ranked {
                b.0.cmp(&a.0)
            } else {
                std::cmp::Ordering::Equal
            })
            .then(a.1.cmp(&b.1))
    });
    v.into_iter().map(|(_, _, e)| e).collect()
}

/// A request to the worker thread.
enum Job {
    /// A screen's data, tagged with the screen's generation.
    Fetch(Screen, u64),
    /// The credential's permissions (`GET /api/v1/auth/me`).
    Me,
    /// Prepare a rollback: the target version's document and the running
    /// one, for the preview.
    PreviewRollback(i64),
    /// Prepare a rollback to the version applied before the running one.
    PreviewUndo,
    Rollback {
        version: i64,
        base: Option<i64>,
    },
    /// Validate `new` through the API and diff it against `old` (the
    /// document of version `base`), for the preview.
    /// A release on a route, with what to say of it.
    PreviewServe {
        title: String,
        base: Option<i64>,
        old: Value,
        new: Value,
        note: String,
        said: Vec<String>,
    },
    PreviewChange {
        title: String,
        base: Option<i64>,
        old: Value,
        new: Value,
        note: String,
    },
    Apply {
        document: Value,
        base: Option<i64>,
        note: String,
    },
    /// Ask the API's domain engine for the document with a domain added.
    PlanDomain(Value),
    /// Ask the API's preset engine for a route set up for an application.
    PlanApp(Value),
    /// Read the PEM files and import them: the API answers a plan.
    PlanImport(ImportFiles),
    /// Ask the gateway to renew an ACME certificate now.
    Renew(String),
    /// Ask the API for a middleware set copied onto routes.
    PlanSet {
        name: String,
        routes: Vec<String>,
    },
    /// Ask Doctor for the fix of one finding (a preview with a digest).
    DoctorPreview {
        base: i64,
        id: String,
        subject: String,
    },
    /// Push the running version to the nodes that drifted.
    SyncNodes,
    /// Ask the Route Inspector, tagged with the Inspector's generation.
    Inspect(Value, u64),
    /// A confirmed call that answers a sentence (purge, delete a set,
    /// apply a Doctor fix).
    Call {
        method: Method,
        path: String,
        body: Option<Value>,
        done: String,
    },
    /// The running document and its version, for what `Then` opens.
    Config(Then),
    /// A folder picker read: the roots (`None`) or one folder, tagged with
    /// the picker's generation.
    Browse {
        generation: u64,
        at: Option<(usize, String)>,
    },
    /// The label builder (text only).
    Labels(Value),
    /// A planning endpoint other than the ones above (rollouts).
    Plan {
        path: String,
        body: Value,
        title: String,
        note: String,
    },
    /// Hash a basic-auth password through the API, then preview the route
    /// with the user added.
    BasicAuth {
        route: String,
        fields: Vec<(&'static str, String)>,
        password: Secret,
        base: Option<i64>,
        old: Value,
    },
    /// Read another proxy's configuration and ask the migration assistant.
    Migrate(build::MigrateInput),
    /// Upload a site release from an archive on this machine.
    Upload {
        site: String,
        path: std::path::PathBuf,
    },
    /// Create a node invite; its code is shown once, with the command the
    /// node runs against `panel` (this terminal's management URL).
    Invite {
        body: Value,
        panel: String,
    },
}

/// What a fetched configuration is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Then {
    /// The upstream form: a new upstream, or the one with this id.
    UpstreamForm(Option<String>),
    UpstreamDelete(String),
    Editor(Scope),
    Export(std::path::PathBuf),
    Import(std::path::PathBuf),
    /// The middleware order editor of a route (after a builder change).
    Order(String),
}

/// What follows an applied change.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Follow {
    /// Offer the application preset for the forward route serving this
    /// domain (after routing a container).
    AppForDomain(String),
    /// The application preset for this route.
    App(String),
    /// The order editor for this route (after a middleware change).
    Order(String),
}

/// A typed password: never shown, never in `Debug`, wiped when dropped.
#[derive(Clone, Default)]
pub struct Secret(zeroize::Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// A read-only text view (labels, an invite code), scrolled with the
/// arrows. Its lines are wiped when it closes.
pub struct Viewer {
    pub title: String,
    pub lines: Vec<String>,
    pub scroll: usize,
}

impl std::fmt::Debug for Viewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Viewer({}, {} lines)", self.title, self.lines.len())
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        for l in &mut self.lines {
            zeroize::Zeroize::zeroize(l);
        }
    }
}

/// An edit waiting for the draw loop to hand the terminal to `$EDITOR`, or
/// one that came back from it, with the text as it was left.
#[derive(Clone)]
pub struct EditRequest {
    scope: Scope,
    base: Option<i64>,
    document: Value,
    text: zeroize::Zeroizing<String>,
    /// The version that changed the same part since the text was begun.
    meanwhile: Option<i64>,
}

/// What a change was typed in. It is kept until the change is applied: a
/// refusal, or Esc on the preview, leads back to it.
#[derive(Debug, Clone)]
enum Typed {
    Form(Box<Form>),
    Text(EditRequest),
    Order(OrderEditor),
}

/// What a job was sent for.
#[derive(Debug, Default)]
struct Asked {
    /// What was typed for it; most jobs have nothing.
    typed: Option<Typed>,
    /// What comes once its change is applied.
    follow: Option<Follow>,
    /// The site its change opens.
    site: Option<Site>,
}

impl From<Option<Typed>> for Asked {
    fn from(typed: Option<Typed>) -> Self {
        Self {
            typed,
            ..Self::default()
        }
    }
}

impl From<Typed> for Asked {
    fn from(typed: Typed) -> Self {
        Some(typed).into()
    }
}

/// The part of `doc` that an edit opens, as text without its secrets.
fn editable(doc: &Value, scope: &Scope) -> Result<String, String> {
    let part = build::redacted(&build::scope_value(doc, scope)?);
    let text = serde_json::to_string_pretty(&part).map_err(|e| e.to_string())?;
    Ok(text + "\n")
}

enum Done {
    Fetched(Screen, u64, Result<Value, String>),
    /// The answer of `Job::Me`.
    Me(Result<Value, String>),
    Preview {
        title: String,
        pending: Pending,
        base: Option<i64>,
        changes: Result<Vec<Change>, String>,
        /// Plain-language lines shown above the differences.
        notes: Vec<String>,
    },
    Changed(Result<Value, String>),
    /// The preview of a plan that opens a site, and that site.
    Opens(Site, Box<Done>),
    /// A preview, and what the running configuration is warned of already.
    Warned(Vec<String>, Box<Done>),
    /// A finished action that changes no configuration.
    Said(Result<String, String>),
    /// A question to put to the operator (a Doctor fix preview).
    Ask(Result<Confirm, String>),
    /// The running document (version, document) for `Then`.
    Config(Then, Result<(Option<i64>, Value), String>),
    /// A folder picker answer: roots when `roots`.
    Browse {
        generation: u64,
        roots: bool,
        answer: Result<Value, String>,
    },
    /// Text to read in the viewer.
    Show(Result<Viewer, String>),
    /// Why something was refused, to say again once what it was typed in can
    /// come back.
    Refused(String),
}

impl Done {
    /// Whether the answer puts something in front of the screen: a
    /// question, a text, an editor, or what it was `typed` in when it is a
    /// refusal.
    fn opens(&self, typed: bool) -> bool {
        match self {
            Self::Me(_) | Self::Fetched(..) | Self::Browse { .. } => false,
            Self::Preview { changes, .. } => typed || changes.is_ok(),
            Self::Opens(_, preview) | Self::Warned(_, preview) => preview.opens(typed),
            Self::Ask(r) => typed || r.is_ok(),
            Self::Show(r) => typed || r.is_ok(),
            Self::Changed(r) => typed && r.is_err(),
            Self::Said(r) => typed && r.is_err(),
            Self::Refused(_) => typed,
            // Written, or asked further, without a window.
            Self::Config(Then::Export(_) | Then::UpstreamDelete(_), Ok(_)) => false,
            Self::Config(_, r) => typed || r.is_ok(),
        }
    }
}

/// A site a plan opens: its address, and of the plan's answer what says when
/// visitors may come.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    url: String,
    names: Vec<String>,
    plan: Value,
}

impl Site {
    /// The site of a domain plan's answer; other plans open none.
    fn of(plan: &Value) -> Option<Self> {
        let mut kept = json!({"acme": {"certificates": plan["document"]["acme"]["certificates"]}});
        for key in ["url", "names", "local_only", "warnings"] {
            kept[key] = plan[key].clone();
        }
        Some(Self {
            url: sanitize(plan["url"].as_str()?),
            names: arr(&plan["names"]).map(s).collect(),
            plan: kept,
        })
    }

    /// What to say when nothing is waited for any more.
    fn is_there(&self, now: &Readiness) -> String {
        let doubts = in_the_way(&self.plan, now);
        let line = served_line(&self.plan, now, &doubts);
        // (As the preview said it: what was missing then may be there by now.)
        let doubts = match doubts.join(" · ") {
            none if none.is_empty() => none,
            some => format!(" What may keep visitors away: {some}"),
        };
        sanitize(&format!("{line}{doubts}"))
    }
}

/// A site that was added, until its certificate is there: a browser that
/// comes earlier shows an error.
struct Arriving {
    site: Site,
    /// When it was applied.
    since: Instant,
}

/// How often the certificate of a new site is looked for, and how long.
const LOOK_FOR_IT_EVERY: Duration = Duration::from_secs(2);
const LOOK_FOR_IT_FOR: Duration = Duration::from_secs(120);

/// What `y` does in an open confirmation.
#[derive(Clone)]
enum Pending {
    Rollback {
        version: i64,
    },
    Apply {
        document: Value,
        note: String,
    },
    Renew {
        name: String,
    },
    SyncNodes,
    Call {
        method: Method,
        path: String,
        body: Option<Value>,
        doing: String,
        done: String,
    },
    Upload {
        site: String,
        path: std::path::PathBuf,
    },
    /// Open the editor again with a text that was refused.
    Edit(EditRequest),
}

/// A confirmation that is open.
#[derive(Clone)]
pub struct Confirm {
    pub title: String,
    pub lines: Vec<String>,
    /// The differences a preview found, shown after `lines` in colour.
    pub changes: Vec<DiffLine>,
    /// The first row shown, for a preview longer than the dialog.
    pub scroll: usize,
    pending: Pending,
    base: Option<i64>,
}

/// One difference in a preview: `+` added, `-` removed, `~` changed, with
/// the values (already redacted by the diff). With a space it is a remark
/// below them, its text in `path`.
#[derive(Debug, Clone, PartialEq)]
pub struct DiffLine {
    pub op: char,
    pub path: String,
    pub old: String,
    pub new: String,
}

impl DiffLine {
    fn from_change(c: &Change) -> Self {
        let shown = |v: &Option<Value>| {
            let mut text = match v {
                None => String::new(),
                Some(Value::String(s)) => sanitize_all(s),
                Some(other) => sanitize_all(&spaced(other)),
            };
            if let Some((end, _)) = text.char_indices().nth(MAX_VALUE) {
                let more = text[end..].chars().count();
                text.truncate(end);
                text.push_str(&format!("… ({more} more characters are not shown)"));
            }
            text
        };
        Self {
            op: match c.op {
                "added" => '+',
                "removed" => '-',
                _ => '~',
            },
            path: sanitize(&c.path),
            old: shown(&c.old),
            new: shown(&c.new),
        }
    }

    /// The differences as a preview shows them, then how many of them it
    /// has no room for.
    fn of_changes(changes: &[Change]) -> Vec<Self> {
        let mut room = MAX_PREVIEW;
        let mut out = Vec::new();
        for c in changes {
            if room == 0 {
                let more = changes.len() - out.len();
                out.push(Self::remark(format!("{more} more changes are not shown")));
                break;
            }
            let line = Self::from_change(c);
            room = room.saturating_sub(line.path.len() + line.old.len() + line.new.len());
            out.push(line);
        }
        out
    }

    fn remark(text: String) -> Self {
        Self {
            op: ' ',
            path: text,
            old: String::new(),
            new: String::new(),
        }
    }

    fn line(&self) -> Line<'static> {
        let (sign, colour) = match self.op {
            ' ' => return Line::styled(self.path.clone(), Style::new().fg(MUTED)),
            '+' => ("+ ", OK),
            '-' => ("- ", BAD),
            _ => ("~ ", WARN),
        };
        let mut spans = vec![
            Span::styled(sign, Style::new().fg(colour).add_modifier(Modifier::BOLD)),
            Span::styled(self.path.clone(), Style::new().fg(brand::FG)),
        ];
        match self.op {
            '+' if !self.new.is_empty() => {
                spans.push(Span::styled(format!("  {}", self.new), Style::new().fg(OK)));
            }
            '-' if !self.old.is_empty() => {
                spans.push(Span::styled(
                    format!("  {}", self.old),
                    Style::new().fg(BAD).add_modifier(Modifier::CROSSED_OUT),
                ));
            }
            // A secret: both sides are shown alike.
            '~' if self.old == self.new => {
                spans.push(Span::styled(
                    "  another value (not shown)",
                    Style::new().fg(OK),
                ));
            }
            '~' => {
                spans.push(Span::styled(
                    format!("  {}", self.old),
                    Style::new().fg(BAD),
                ));
                spans.push(Span::styled(" → ", Style::new().fg(MUTED)));
                spans.push(Span::styled(self.new.clone(), Style::new().fg(OK)));
            }
            _ => {}
        }
        Line::from(spans)
    }
}

/// A value as JSON with a space between its parts, where a row may end: a
/// name or an address stays in one piece.
fn spaced(v: &Value) -> String {
    match v {
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(spaced).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(o) => {
            let part = |(k, v): (&String, &Value)| format!("{}: {}", json!(k), spaced(v));
            let parts: Vec<String> = o.iter().map(part).collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => other.to_string(),
    }
}

/// The form that is open: edits a copy of the document fetched with
/// version `base` (forms that build a request carry no document).
#[derive(Clone)]
pub struct Form {
    pub title: String,
    pub fields: Vec<(&'static str, String)>,
    pub at: usize,
    original: Option<String>,
    kind: FormKind,
    base: Option<i64>,
    document: Value,
    /// Values `←→` cycle through, per field (empty: free text only).
    pub choices: Vec<Vec<String>>,
    /// Fields that take a folder on the server (`Ctrl-O` browses).
    pub folders: Vec<usize>,
    /// A masked field: what is typed there goes here, never into `fields`.
    secret: Option<(usize, Secret)>,
    /// Why the last Enter was refused (a local check or the API's answer),
    /// shown inside the form, as the panel shows it under its fields.
    pub error: Option<String>,
    /// Why the last text was not taken, shown in the error's place until
    /// the next key.
    too_long: Option<String>,
    /// The cursor in the field at `at`, a byte offset on a grapheme
    /// boundary. `None`: the field was just entered from the keyboard (or
    /// its choice changed) and its whole value is selected, so typing
    /// replaces it, as in any text field; the cursor shows at its end.
    pub cursor: Option<usize>,
}

/// A question of a form: its label, the answer it starts with and the
/// choices there are.
type Question = (&'static str, String, Vec<String>);

fn ask(label: &'static str, value: &str, choices: &[&str]) -> Question {
    let choices = choices.iter().map(|c| (*c).to_owned()).collect();
    (label, value.to_owned(), choices)
}

/// What turning automatic certificates on asks for.
fn terms_questions() -> Vec<Question> {
    let [agree, email] = ACME_FIELDS;
    vec![ask(agree, "no", &["no", "yes"]), ask(email, "", &[])]
}

impl Form {
    fn new(
        title: String,
        fields: Vec<(&'static str, String)>,
        kind: FormKind,
        base: Option<i64>,
        document: Value,
    ) -> Self {
        let n = fields.len();
        Self {
            title,
            fields,
            at: 0,
            original: None,
            kind,
            base,
            document,
            choices: vec![Vec::new(); n],
            folders: Vec::new(),
            secret: None,
            error: None,
            too_long: None,
            cursor: None,
        }
    }

    /// A form of questions, each with the choices `←→` goes through.
    fn asking(
        title: String,
        questions: Vec<Question>,
        kind: FormKind,
        base: Option<i64>,
        document: Value,
    ) -> Self {
        let mut choices = Vec::with_capacity(questions.len());
        let fields = questions
            .into_iter()
            .map(|(label, value, c)| {
                choices.push(c);
                (label, value)
            })
            .collect();
        Self::new(title, fields, kind, base, document).choices(choices)
    }

    fn choices(mut self, c: Vec<Vec<String>>) -> Self {
        self.choices.resize(self.fields.len(), Vec::new());
        for (i, x) in c.into_iter().enumerate() {
            if let Some(slot) = self.choices.get_mut(i) {
                *slot = x;
            }
        }
        self
    }

    fn folder(mut self, i: usize) -> Self {
        self.folders.push(i);
        self
    }

    /// Adds questions after those that are there.
    fn ask_more(&mut self, questions: Vec<Question>) {
        self.choices.resize(self.fields.len(), Vec::new());
        for (label, value, choices) in questions {
            self.fields.push((label, value));
            self.choices.push(choices);
        }
    }

    /// Moves the focus to field `i`, with the cursor at its end.
    pub fn focus(&mut self, i: usize) {
        if i < self.fields.len() {
            self.at = i;
            self.cursor = None;
            self.too_long = None;
        }
    }

    fn masked(&self) -> bool {
        self.secret.as_ref().is_some_and(|(i, _)| *i == self.at)
    }

    /// The text of the field in focus (the masked one's secret) and its
    /// cursor, for an edit.
    fn with_text<R>(&mut self, op: impl FnOnce(&mut String, &mut usize) -> R) -> Option<R> {
        let masked = self.masked();
        let text: &mut String = if masked {
            let t: &mut String = &mut self.secret.as_mut()?.1.0;
            // Room for the longest secret up front: growing the string
            // would leave a copy of what was typed in freed memory.
            if t.is_empty() && t.capacity() < 512 {
                t.reserve(512);
            }
            t
        } else {
            &mut self.fields.get_mut(self.at)?.1
        };
        let mut at = self.cursor.unwrap_or(text.len());
        let r = op(text, &mut at);
        self.cursor = Some(at);
        Some(r)
    }

    /// One editing step in the field in focus.
    /// Whether the whole value of the field in focus is selected.
    pub fn all_selected(&self) -> bool {
        self.cursor.is_none() && self.cursor_at() > 0
    }

    pub fn edit(&mut self, e: input::Edit) {
        use input::Edit as E;
        if self.all_selected() {
            // On a selection: a deletion removes all of it, a move leaves
            // the cursor at its start or end.
            match e {
                E::Backspace | E::Delete | E::CutToStart | E::CutWord => {
                    self.with_text(|t, at| {
                        t.clear();
                        *at = 0;
                    });
                    return;
                }
                E::Left | E::WordLeft | E::Home => {
                    self.cursor = Some(0);
                    return;
                }
                E::Right | E::WordRight | E::End => {
                    self.cursor = Some(self.cursor_at());
                    return;
                }
                E::CutToEnd => {
                    self.cursor = Some(self.cursor_at());
                    return;
                }
            }
        }
        self.with_text(|t, at| input::apply(t, at, e));
        self.sync();
    }

    /// Text typed or pasted at the cursor; it replaces a selected value.
    /// What the field has no room for is not taken at all and the form
    /// says so: cut, `10.0.0.0/24` becomes the far wider `10.0.0.0/2`.
    pub fn type_text(&mut self, s: &str) {
        let max = if self.masked() { MAX_SECRET } else { MAX_FIELD };
        let replace = self.all_selected();
        let room = if replace {
            max
        } else {
            max.saturating_sub(self.text().chars().count())
        };
        let mut new = s.chars().filter(|c| !c.is_control());
        if new.clone().nth(room).is_some() {
            self.too_long = Some(format!(
                "too long, so nothing was added: this field takes at most {max} characters"
            ));
            return;
        }
        self.too_long = None;
        if new.next().is_none() {
            return;
        }
        self.with_text(|t, at| {
            if replace {
                t.clear();
                *at = 0;
            }
            input::insert(t, at, s);
        });
        self.sync();
    }

    /// The text of the field in focus (the masked one's secret).
    fn text(&self) -> &str {
        if self.masked() {
            self.secret.as_ref().map_or("", |(_, p)| p.0.as_str())
        } else {
            self.fields.get(self.at).map_or("", |f| f.1.as_str())
        }
    }

    /// The cursor in the field in focus, as a byte offset.
    pub fn cursor_at(&self) -> usize {
        let len = self.text().len();
        self.cursor.map_or(len, |c| c.min(len))
    }

    /// Moves field `at` to the next (`by` 1) or previous choice.
    fn cycle(&mut self, by: isize) {
        let Some(c) = self.choices.get(self.at).filter(|c| !c.is_empty()) else {
            return;
        };
        let cur = self.fields[self.at].1.trim().to_ascii_lowercase();
        let n = c.len() as isize;
        let next = match c.iter().position(|x| x.to_ascii_lowercase() == cur) {
            Some(i) => (i as isize + by).rem_euclid(n),
            None => 0,
        };
        self.fields[self.at].1 = c[next as usize].clone();
        self.cursor = None;
        self.sync();
    }

    /// Choices that follow another field: a route's Status offers what its
    /// Action takes (no redirect statuses for `respond`).
    fn sync(&mut self) {
        if self.kind == FormKind::Route
            && let (Some(action), Some(slot)) = (
                self.fields.get(rf::ACTION),
                self.choices.get_mut(rf::STATUS),
            )
        {
            *slot = build::status_choices(&action.1);
        }
    }
}

/// Which form is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    Route,
    Domain,
    Import,
    /// An application preset for route `0`.
    App(String),
    Purge,
    SetApply,
    SetDelete,
    /// The Route Inspector's question.
    Inspect,
    /// Serve release `release` of `site` (folder `root`) on a route.
    Serve {
        site: String,
        release: String,
        root: String,
    },
    /// Route a domain to this container (its `GET /containers` entry).
    ContainerRoute(Value),
    /// The label builder.
    Labels,
    /// An upstream: new, or `Form::original`.
    Upstream,
    /// A canary step on this upstream.
    Rollout(String),
    /// The middleware builder's first step, for this route.
    MiddlewarePick(String),
    /// One middleware of a route.
    Middleware {
        route: String,
        kind: MwKind,
    },
    Export,
    ImportConfig,
    Migrate,
    SiteCreate,
    Upload,
    Invite,
}

/// One middleware of the order editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderRow {
    pub kind: MiddlewareKind,
    /// Switched on (not in `disabled`).
    pub on: bool,
    /// An access check: the only rows that move.
    pub access: bool,
}

/// The middleware order editor that is open: edits a copy of the document
/// fetched with version `base`.
#[derive(Clone)]
pub struct OrderEditor {
    pub route: String,
    pub rows: Vec<OrderRow>,
    pub at: usize,
    /// The first row shown, once it was scrolled; until then, and after any
    /// other key, the selected middleware is kept in view.
    scroll: Option<usize>,
    base: Option<i64>,
    document: Value,
}

fn route_value<'a>(doc: &'a Value, id: &str) -> Result<&'a Value, String> {
    arr(&doc["routes"])
        .find(|r| r["id"].as_str() == Some(id))
        .ok_or_else(|| "that route is no longer in the configuration; refresh".to_owned())
}

/// The id in list `v` that shows as `shown` (rows hold sanitized text).
fn find_id(v: &Value, shown: &str) -> Option<String> {
    arr(v)
        .filter_map(|x| x["id"].as_str())
        .find(|id| *id == shown || sanitize(id) == shown)
        .map(str::to_owned)
}

fn parse_route(v: &Value) -> Result<Route, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("the route does not parse: {e}"))
}

/// The rows of route `id`: its access checks in the order they run (those
/// switched off after them), then its other middlewares in phase order.
pub fn order_rows(doc: &Value, id: &str) -> Result<Vec<OrderRow>, String> {
    let route = parse_route(route_value(doc, id)?)?;
    if matches!(
        route.action,
        ployrix_gateway_config::RouteAction::RedirectHttps { .. }
    ) {
        return Err("a redirect_https route runs no middleware".into());
    }
    let m = &route.middlewares;
    let running = m.access_order();
    let keyed = m.rate_limit.is_some_and(|r| !r.key.is_ip());
    let is_access = |k: MiddlewareKind| {
        AccessStep::CANONICAL.iter().any(|s| s.kind() == k)
            && !(keyed && k == MiddlewareKind::RateLimit)
    };
    let mut rows: Vec<OrderRow> = running
        .iter()
        .map(|s| OrderRow {
            kind: s.kind(),
            on: true,
            access: true,
        })
        .collect();
    for k in MiddlewareKind::ALL {
        if m.has(k) && !rows.iter().any(|r| r.kind == k) && is_access(k) {
            rows.push(OrderRow {
                kind: k,
                on: m.runs(k),
                access: true,
            });
        }
    }
    for k in MiddlewareKind::ALL {
        if m.has(k) && !is_access(k) {
            rows.push(OrderRow {
                kind: k,
                on: m.runs(k),
                access: false,
            });
        }
    }
    Ok(rows)
}

/// Moves row `at` by one within the access checks; the row's new place.
pub fn move_row(rows: &mut [OrderRow], at: usize, by: isize) -> usize {
    let Some(to) = at.checked_add_signed(by) else {
        return at;
    };
    match (rows.get(at), rows.get(to)) {
        (Some(a), Some(b)) if a.access && b.access => {
            rows.swap(at, to);
            to
        }
        _ => at,
    }
}

/// The document with route `id`'s `order` and `disabled` set from `rows`
/// (left out when they change nothing), checked as the gateway checks them.
pub fn with_order_rows(doc: &Value, id: &str, rows: &[OrderRow]) -> Result<Value, String> {
    route_value(doc, id)?;
    let mut new = doc.clone();
    let Some(route) = new["routes"]
        .as_array_mut()
        .and_then(|a| a.iter_mut().find(|r| r["id"].as_str() == Some(id)))
    else {
        return Err("that route is no longer in the configuration; refresh".into());
    };
    let Some(m) = route["middlewares"].as_object_mut() else {
        return Err("this route has no middleware".into());
    };
    let name = |k: MiddlewareKind| Value::from(k.name());
    let order: Vec<MiddlewareKind> = rows
        .iter()
        .filter(|r| r.access && r.on)
        .map(|r| r.kind)
        .collect();
    let canonical: Vec<MiddlewareKind> = AccessStep::CANONICAL
        .iter()
        .map(|s| s.kind())
        .filter(|k| order.contains(k))
        .collect();
    if order == canonical {
        m.remove("order");
    } else {
        m.insert("order".into(), order.into_iter().map(name).collect());
    }
    let mut off: Vec<MiddlewareKind> = rows.iter().filter(|r| !r.on).map(|r| r.kind).collect();
    off.sort();
    if off.is_empty() {
        m.remove("disabled");
    } else {
        m.insert("disabled".into(), off.into_iter().map(name).collect());
    }
    let parsed = parse_route(route)?;
    if let Err(e) = GatewayConfig::validate_middlewares(&parsed.middlewares) {
        return Err(e.to_string());
    }
    Ok(new)
}

/// What route `id` runs with `rows` applied, one line per phase, then the
/// warnings: the gateway's own phase model.
pub fn order_preview(doc: &Value, id: &str, rows: &[OrderRow]) -> Vec<String> {
    let route = match with_order_rows(doc, id, rows)
        .and_then(|d| route_value(&d, id).and_then(parse_route))
    {
        Ok(r) => r,
        Err(e) => return vec![format!("! {e}")],
    };
    let mut lines: Vec<String> = Vec::new();
    let mut last = String::new();
    for s in route.pipeline() {
        let phase = serde_json::to_value(s.phase)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let step = if s.disabled {
            format!("({} off)", s.step)
        } else {
            s.step.clone()
        };
        if phase == last {
            if let Some(l) = lines.last_mut() {
                l.push_str(" › ");
                l.push_str(&step);
            }
        } else {
            lines.push(format!("{phase:<19} {step}"));
            last = phase;
        }
    }
    for w in route.middlewares.order_warnings() {
        lines.push(format!("! {}", w.message));
    }
    lines
}

// Hand-written `Debug` for everything that holds a configuration document
// (which carries basic-auth hashes and upstream header values) or a
// fetched screen: a stray `{:?}` never prints them.

impl std::fmt::Debug for Data {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Ready(_) => f.write_str("Ready(..)"),
            Self::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
        }
    }
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Fetch(..) => "Job::Fetch",
            Self::Me => "Job::Me",
            Self::PreviewRollback(..) => "Job::PreviewRollback",
            Self::PreviewUndo => "Job::PreviewUndo",
            Self::Rollback { .. } => "Job::Rollback",
            Self::PreviewServe { .. } => "Job::PreviewServe",
            Self::PreviewChange { .. } => "Job::PreviewChange",
            Self::Apply { .. } => "Job::Apply",
            Self::PlanDomain(..) => "Job::PlanDomain",
            Self::PlanApp(..) => "Job::PlanApp",
            Self::PlanImport(..) => "Job::PlanImport",
            Self::Renew(..) => "Job::Renew",
            Self::PlanSet { .. } => "Job::PlanSet",
            Self::DoctorPreview { .. } => "Job::DoctorPreview",
            Self::SyncNodes => "Job::SyncNodes",
            Self::Inspect(..) => "Job::Inspect",
            Self::Call { .. } => "Job::Call",
            Self::Config(..) => "Job::Config",
            Self::Browse { .. } => "Job::Browse",
            Self::Labels(..) => "Job::Labels",
            Self::Plan { .. } => "Job::Plan",
            Self::BasicAuth { .. } => "Job::BasicAuth",
            Self::Migrate(..) => "Job::Migrate",
            Self::Upload { .. } => "Job::Upload",
            Self::Invite { .. } => "Job::Invite",
        })
    }
}

impl std::fmt::Debug for Done {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Fetched(..) => "Done::Fetched",
            Self::Me(..) => "Done::Me",
            Self::Preview { .. } => "Done::Preview",
            Self::Changed(..) => "Done::Changed",
            Self::Said(..) => "Done::Said",
            Self::Ask(..) => "Done::Ask",
            Self::Config(..) => "Done::Config",
            Self::Browse { .. } => "Done::Browse",
            Self::Show(..) => "Done::Show",
            Self::Opens(..) => "Done::Opens",
            Self::Warned(..) => "Done::Warned",
            Self::Refused(_) => "Done::Refused",
        })
    }
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rollback { .. } => "Pending::Rollback",
            Self::Apply { .. } => "Pending::Apply",
            Self::Renew { .. } => "Pending::Renew",
            Self::SyncNodes => "Pending::SyncNodes",
            Self::Call { .. } => "Pending::Call",
            Self::Upload { .. } => "Pending::Upload",
            Self::Edit(..) => "Pending::Edit",
        })
    }
}

impl std::fmt::Debug for Confirm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Confirm")
            .field("title", &self.title)
            .field("pending", &self.pending)
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for EditRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EditRequest")
            .field("scope", &self.scope)
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Form")
            .field("title", &self.title)
            .field("kind", &self.kind)
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OrderEditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderEditor")
            .field("route", &self.route)
            .field("at", &self.at)
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("screen", &self.screen)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Where the Traffic screen's numbers come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveMode {
    /// The Traffic screen is not in front: no stream is open.
    Off,
    /// Opening (or reopening) the panel's stream.
    Connecting,
    /// Readings arrive from the stream.
    Live,
    /// The stream failed; `GET /traffic/routes` every 5 s.
    Polling,
}

/// A live reading older than this is shown as STALE (the panel sends one
/// every 2 s).
const LIVE_STALE: Duration = Duration::from_secs(10);

/// The whole interface state; drawing and keys only touch this.
pub struct App {
    pub screen: Screen,
    pub data: [Data; SCREENS],
    fetched: [Option<Instant>; SCREENS],
    in_flight: [bool; SCREENS],
    /// Bumped whenever a screen's data is known to be outdated (after a
    /// change); an answer to an older request is dropped, so a fetch that
    /// started before a rollback cannot overwrite what followed it.
    generation: [u64; SCREENS],
    /// When the shown data was last fetched successfully; set apart from
    /// `fetched` so a failed refresh can be shown as stale data.
    good_at: [Option<Instant>; SCREENS],
    stale: [bool; SCREENS],
    pub selected: usize,
    /// The row each screen had selected when it was left.
    remembered: [usize; SCREENS],
    /// The key overlay (`?`).
    pub help: bool,
    /// The first line of the help overlay shown (it scrolls when the
    /// terminal is shorter than the list of keys).
    help_scroll: usize,
    /// Upstream responses per second and 5xx per second, one point per
    /// status reading, newest last; and the totals they were taken from.
    rates: std::collections::VecDeque<(f64, f64)>,
    rates_from: Option<(Instant, u64, u64)>,
    /// When the next background read for the sidebar's badges is due.
    watch_at: Option<Instant>,
    /// Whether those reads run: on in the terminal, off in tests that
    /// count the requests of the screen in front.
    pub watching: bool,
    /// Each screen's sort: the column and whether it runs high to low.
    sort: [Option<(usize, bool)>; SCREENS],
    /// The mouse is read unless turned off (`M`) to select text.
    pub mouse: bool,
    /// Where the last frame drew what a click can hit.
    hits: std::cell::RefCell<Hits>,
    pub filter: String,
    pub filtering: bool,
    pub palette: Option<(String, usize)>,
    pub confirm: Option<Confirm>,
    pub form: Option<Form>,
    pub order: Option<OrderEditor>,
    pub status: String,
    pub target: String,
    /// The Inspector's last question, asked again on `r`.
    inspect_last: Option<Value>,
    /// The folder picker over the open form.
    pub picker: Option<picker::Picker>,
    /// Bumped for every picker request; older answers are dropped.
    picker_generation: u64,
    /// A read-only text view (labels, an invite code).
    pub viewer: Option<Viewer>,
    /// Taken by the draw loop, which hands the terminal to `$EDITOR`.
    pub edit: Option<EditRequest>,
    jobs: mpsc::SyncSender<Job>,
    /// The credential's permissions, as the panel names them; `None`
    /// until known.
    perms: Option<Vec<String>>,
    /// Jobs sent and not answered yet: the loop waits less for input
    /// while one is out, so an answer is drawn as soon as it arrives.
    outstanding: usize,
    /// Opens the live traffic stream while `true` (the reader thread);
    /// `None`: no stream, the Traffic screen polls.
    live: Option<tokio::sync::watch::Sender<bool>>,
    pub live_mode: LiveMode,
    /// When the last live reading arrived.
    live_at: Option<Instant>,
    /// The panel's `event: error` (the gateway could not be read).
    live_problem: Option<String>,
    /// For every job whose answer may open something: what it was sent for,
    /// oldest first. The worker answers in the order it was asked, so an
    /// answer finds its own form or text, and what comes after it.
    asked: std::collections::VecDeque<Asked>,
    /// Answers that open something, with what they were asked for, while
    /// something else takes the keys: a letter typed there must not answer a
    /// question that came up under it.
    held: std::collections::VecDeque<(Done, Asked)>,
    /// What is behind the confirmation or the labels in front: closing them
    /// leads back to what was typed, and applying goes on with the rest.
    parked: Asked,
    /// When a letter that is no answer was last typed at a confirmation, or
    /// the rest of its word.
    stray: Option<Instant>,
    /// The key that answered the last confirmation, and when it was last
    /// pressed.
    answered: Option<(KeyCode, Instant)>,
    /// What was in front when the mouse was last pressed, and when that was.
    clicked: Option<(Layer, Instant)>,
    /// Which button of the confirmation has the focus: Apply (`true`) or
    /// Cancel, the one it opens with.
    confirm_apply: bool,
    /// The actions menu (`.` or a right click on a row): the screen's
    /// keys and the entry selected.
    pub menu: Option<(Vec<keys::Key>, usize)>,
    /// Space: the screen in front is not refreshed (and live readings are
    /// not taken) until Space again, so a row can be read in peace.
    pub paused: bool,
    /// When the status line last changed; a message goes after a while so
    /// the footer shows the screen's keys again.
    status_seen: (String, Option<Instant>),
    /// Tab moves the keys between the sidebar (`true`: ↑↓ pick a screen)
    /// and the screen in front.
    pub nav_focus: bool,
    /// The last answer of the panel: when it last answered, and the last
    /// failure since then (shown in the header).
    conn: (Option<Instant>, Option<String>),
    /// Runs as soon as the screen in front has loaded, unless a key or a
    /// click comes first.
    waiting: Option<Command>,
    arriving: Option<Arriving>,
}

fn idx(s: Screen) -> usize {
    Screen::ALL.iter().position(|x| *x == s).unwrap_or(0)
}

impl App {
    fn new(target: String, jobs: mpsc::SyncSender<Job>) -> Self {
        Self {
            screen: Screen::Overview,
            data: Default::default(),
            fetched: [None; SCREENS],
            in_flight: [false; SCREENS],
            generation: [0; SCREENS],
            good_at: [None; SCREENS],
            stale: [false; SCREENS],
            selected: 0,
            remembered: [0; SCREENS],
            help: false,
            help_scroll: 0,
            mouse: true,
            hits: std::cell::RefCell::default(),
            sort: [None; SCREENS],
            watch_at: None,
            rates: std::collections::VecDeque::new(),
            rates_from: None,
            watching: false,
            filter: String::new(),
            filtering: false,
            palette: None,
            confirm: None,
            form: None,
            order: None,
            status: String::new(),
            target,
            inspect_last: None,
            picker: None,
            picker_generation: 0,
            viewer: None,
            edit: None,
            jobs,
            perms: None,
            outstanding: 0,
            live: None,
            live_mode: LiveMode::Off,
            live_at: None,
            live_problem: None,
            asked: std::collections::VecDeque::new(),
            held: std::collections::VecDeque::new(),
            parked: Asked::default(),
            stray: None,
            answered: None,
            clicked: None,
            confirm_apply: false,
            menu: None,
            paused: false,
            status_seen: (String::new(), None),
            nav_focus: false,
            conn: (None, None),
            waiting: None,
            arriving: None,
        }
    }

    /// Opens the stream while the Traffic screen is in front and closes it
    /// everywhere else; nothing else ever opens it.
    fn sync_live(&mut self) {
        let Some(tx) = &self.live else {
            return;
        };
        let want = self.screen == Screen::Traffic;
        if *tx.borrow() != want {
            tx.send_replace(want);
        }
        match (want, self.live_mode) {
            (true, LiveMode::Off) => {
                self.live_mode = LiveMode::Connecting;
                self.live_problem = None;
            }
            (false, m) if m != LiveMode::Off => self.live_mode = LiveMode::Off,
            _ => {}
        }
    }

    /// What the live reader posted since the last frame.
    pub fn live_msgs(&mut self, msgs: Vec<live::Msg>) {
        if self.paused {
            return;
        }
        for m in msgs {
            // Late messages of a stream that was closed.
            if self.live_mode == LiveMode::Off {
                continue;
            }
            match m {
                live::Msg::Connecting(_) => {
                    if self.live_mode != LiveMode::Polling {
                        self.live_mode = LiveMode::Connecting;
                    }
                }
                live::Msg::Traffic(mut v) => {
                    let i = idx(Screen::Traffic);
                    v["live"] = Value::Bool(true);
                    self.data[i] = Data::Ready(v);
                    let now = Instant::now();
                    self.good_at[i] = Some(now);
                    self.fetched[i] = Some(now);
                    self.stale[i] = false;
                    // A poll still in flight must not replace the reading.
                    self.generation[i] += 1;
                    self.in_flight[i] = false;
                    if self.live_mode == LiveMode::Polling || self.live_problem.is_some() {
                        self.status.clear();
                    }
                    self.live_mode = LiveMode::Live;
                    self.live_at = Some(now);
                    self.live_problem = None;
                    if self.screen == Screen::Traffic {
                        self.selected = self.selected.min(self.visible_len().saturating_sub(1));
                    }
                }
                live::Msg::Gateway(e) => {
                    self.status = format!("live: the gateway could not be read: {}", sanitize(&e));
                    self.live_problem = Some(e);
                }
                live::Msg::Failed(n, e) => {
                    if self.live_mode != LiveMode::Polling {
                        self.live_mode = LiveMode::Connecting;
                        self.status =
                            format!("live stream: {} (failure {n}; retrying)", sanitize(&e));
                    }
                }
                live::Msg::Fallback(e) => {
                    self.live_mode = LiveMode::Polling;
                    // Poll now; stream readings are not a base for rates.
                    let i = idx(Screen::Traffic);
                    self.fetched[i] = None;
                    self.status = format!(
                        "live stream unavailable ({}); polling every 5 s, trying the stream again every minute",
                        sanitize(&e)
                    );
                }
            }
        }
    }

    /// The Traffic screen's mode: LIVE, POLLING, STALE or CONNECTING.
    pub fn traffic_mode(&self, now: Instant) -> &'static str {
        let i = idx(Screen::Traffic);
        match self.live_mode {
            LiveMode::Live
                if self.live_problem.is_none()
                    && self
                        .live_at
                        .is_some_and(|t| now.duration_since(t) < LIVE_STALE) =>
            {
                "LIVE"
            }
            LiveMode::Live => "STALE",
            LiveMode::Polling | LiveMode::Off if self.stale[i] => "STALE",
            LiveMode::Polling | LiveMode::Off => "POLLING",
            LiveMode::Connecting if matches!(self.data[i], Data::Ready(_)) => "STALE",
            LiveMode::Connecting => "CONNECTING",
        }
    }

    /// Queues a job; false when the (small, bounded) queue is full or the
    /// worker is gone.
    fn send(&mut self, j: Job) -> bool {
        let reads = matches!(
            j,
            Job::Me | Job::Fetch(..) | Job::Inspect(..) | Job::Browse { .. }
        );
        let ok = self.jobs.try_send(j).is_ok();
        if ok {
            self.outstanding += 1;
            if !reads {
                self.asked.push_back(Asked::default());
            }
        } else {
            self.status = "busy; try again".into();
        }
        ok
    }

    /// Queues a job with what it is for: what was typed comes back when the
    /// job is refused, or cannot be queued.
    fn send_for(&mut self, what: impl Into<Asked>, j: Job) -> bool {
        let what = what.into();
        let ok = self.send(j);
        if !ok {
            let e = std::mem::take(&mut self.status);
            self.refused(what.typed, e);
        } else if let Some(last) = self.asked.back_mut() {
            *last = what;
        }
        ok
    }

    /// Marks a screen's data outdated: fetched again when in front, and
    /// answers to requests made before now are ignored.
    fn invalidate(&mut self, s: Screen) {
        let i = idx(s);
        self.fetched[i] = None;
        self.generation[i] += 1;
        self.in_flight[i] = false;
    }

    /// The change that adds a site was applied.
    fn site_applied(&mut self, site: Site) {
        let url = &site.url;
        if url.starts_with("https:") {
            self.status = format!("{} · {url} waits for its certificate…", self.status);
            let since = Instant::now();
            self.arriving = Some(Arriving { site, since });
        } else {
            let now = Readiness::Ready {
                proven: false,
                distrusted: Vec::new(),
            };
            self.status = format!("{} · {}", self.status, site.is_there(&now));
        }
    }

    /// Asks for the certificates while a new site waits for its own.
    fn look_for_it(&mut self, now: Instant) {
        let Some(since) = self.arriving.as_ref().map(|a| a.since) else {
            return;
        };
        if now.duration_since(since) >= LOOK_FOR_IT_FOR {
            self.arriving = None;
            self.status = "no certificate yet: the Certificates screen shows when it comes".into();
            return;
        }
        let i = idx(Screen::Certificates);
        let due = self.fetched[i].is_none_or(|t| now.duration_since(t) >= LOOK_FOR_IT_EVERY);
        if due && !self.in_flight[i] {
            self.in_flight[i] = self.send(Job::Fetch(Screen::Certificates, self.generation[i]));
        }
    }

    /// Says when the certificate of a new site is there, or why it is not.
    fn has_it_arrived(&mut self) {
        let Some(a) = &self.arriving else { return };
        let Data::Ready(v) = &self.data[idx(Screen::Certificates)] else {
            return;
        };
        self.status = match readiness(&a.site.names, v, unix_now(), &a.site.plan) {
            Readiness::Waiting(_) => return,
            now @ Readiness::Ready { .. } => a.site.is_there(&now),
            Readiness::Failing { names, why, file } => {
                let (names, why) = (sanitize(&names.join(" and ")), sanitize(&why));
                if file {
                    format!(
                        "there is a problem with the certificate for {names}: {why}. It comes from a file: renew or repair that, or import another certificate"
                    )
                } else {
                    format!(
                        "no certificate for {names} yet, the gateway tries again by itself: {why}"
                    )
                }
            }
        };
        self.arriving = None;
    }

    /// Asks for the screen in front when its data is older than its
    /// interval; other screens are not polled.
    fn tick(&mut self, now: Instant) {
        // Here and not at the key that made room: the keys typed along with
        // that one are handled by now, so none of them answers this.
        if !self.in_front()
            && let Some((d, asked)) = self.held.pop_front()
        {
            self.status.clear();
            self.answer(d, asked);
        }
        self.sync_live();
        self.watch(now);
        self.look_for_it(now);
        // A message stays 8 s after it last changed (an error 20 s, a long
        // one as long as it takes to read), then the footer shows the
        // screen's keys again.
        if self.status != self.status_seen.0 {
            self.status_seen = (self.status.clone(), Some(now));
        } else if let Some(t) = self.status_seen.1 {
            let keep = if self.arriving.is_some() {
                LOOK_FOR_IT_FOR
            } else if self.form.is_some() || self.confirm.is_some() {
                Duration::from_secs(60)
            } else {
                let error = self.status.contains("fail")
                    || self.status.contains("HTTP 4")
                    || self.status.contains("HTTP 5");
                let read = self.status.chars().count() as u64 / 10;
                Duration::from_secs(read.max(if error { 20 } else { 8 }))
            };
            if !self.status.is_empty() && now.duration_since(t) >= keep {
                self.status.clear();
                self.status_seen = (String::new(), None);
            }
        }
        if self.paused {
            return;
        }
        let i = idx(self.screen);
        // The stream feeds the Traffic screen; it polls only after the
        // stream failed (or when there is no stream).
        if self.screen == Screen::Traffic
            && self.live.is_some()
            && self.live_mode != LiveMode::Polling
        {
            return;
        }
        let due = match (self.fetched[i], self.screen.interval()) {
            (None, _) => true,
            (Some(t), Some(every)) => now.duration_since(t) >= every,
            (Some(_), None) => false,
        };
        // A screen without reads (the Inspector) asks only when told to.
        if due && !self.in_flight[i] && !self.screen.sources().is_empty() {
            // Only marked in flight when queued; a full queue retries on
            // the next tick instead of waiting forever.
            self.in_flight[i] = self.send(Job::Fetch(self.screen, self.generation[i]));
        }
    }

    /// Keeps the badges' screens fresh while another is in front: one read
    /// at a time, every `WATCH_GAP`, each screen at most every
    /// `WATCH_EVERY`. The first waits `WATCH_GAP` so starting up asks for
    /// the screen in front alone.
    fn watch(&mut self, now: Instant) {
        if !self.watching {
            return;
        }
        let at = *self.watch_at.get_or_insert(now + WATCH_GAP);
        if now < at {
            return;
        }
        self.watch_at = Some(now + WATCH_GAP);
        for s in WATCHED {
            let i = idx(s);
            let due = self.fetched[i].is_none_or(|t| now.duration_since(t) >= WATCH_EVERY);
            if s != self.screen && due && !self.in_flight[i] {
                self.in_flight[i] = self.send(Job::Fetch(s, self.generation[i]));
                return;
            }
        }
    }

    /// How many rows of `s` are failing (red) or else need attention
    /// (amber), from its last data; `None` when nothing is wrong or the
    /// screen has no badge.
    fn badge(&self, s: Screen) -> Option<(usize, ratatui::style::Color)> {
        if !WATCHED.contains(&s) && s != Screen::Diagnostics {
            return None;
        }
        let Data::Ready(v) = &self.data[idx(s)] else {
            return None;
        };
        let r = rows(s, v);
        let count = |want: Tone| {
            r.rows
                .iter()
                .filter(|row| {
                    row.iter()
                        .enumerate()
                        .any(|(c, t)| table::tone(r.head.get(c).copied().unwrap_or(""), t) == want)
                })
                .count()
        };
        match (count(Tone::Bad), count(Tone::Warn)) {
            (0, 0) => None,
            (0, w) => Some((w, WARN)),
            (b, _) => Some((b, BAD)),
        }
    }

    /// Adds a point to the Overview's charts from a status reading: the
    /// change in all upstream responses and in 5xx since the last reading,
    /// per second. A counter that went down (the gateway restarted) starts
    /// over without a point.
    fn record_rates(&mut self, v: &Value, now: Instant) {
        let mut total = 0_u64;
        let mut five = 0_u64;
        for t in arr(&v["upstreams"]).flat_map(|u| arr(&u["targets"])) {
            if let Some(r) = t["responses"].as_object() {
                total += r.values().filter_map(Value::as_u64).sum::<u64>();
                five += r.get("5xx").and_then(Value::as_u64).unwrap_or(0);
            }
        }
        if let Some((then, t0, f0)) = self.rates_from {
            let secs = now.duration_since(then).as_secs_f64();
            if secs >= 0.5 && total >= t0 && five >= f0 {
                #[allow(clippy::cast_precision_loss)] // counts far below 2^52
                self.rates
                    .push_back(((total - t0) as f64 / secs, (five - f0) as f64 / secs));
                while self.rates.len() > RATE_POINTS {
                    self.rates.pop_front();
                }
            } else if secs < 0.5 {
                return;
            }
        }
        self.rates_from = Some((now, total, five));
    }

    fn go(&mut self, s: Screen) {
        // Coming back to a screen finds the row it was on.
        self.remembered[idx(self.screen)] = self.selected;
        self.screen = s;
        self.selected = self.remembered[idx(s)];
        self.filter.clear();
        self.filtering = false;
    }

    fn rows(&self) -> Option<Rows> {
        match &self.data[idx(self.screen)] {
            Data::Ready(v) => Some(rows(self.screen, v)),
            _ => None,
        }
    }

    /// The rows of the screen in front as shown: filtered, then sorted.
    fn shown<'a>(&self, rows: &'a [Vec<String>]) -> Vec<&'a Vec<String>> {
        let mut v = filtered(rows, &self.filter);
        if let Some((col, desc)) = self.sort[idx(self.screen)] {
            table::sort(&mut v, col, desc);
        }
        v
    }

    /// Moves the sort to the next (`step` 1) or previous (`step` -1)
    /// column, or flips its direction (`step` 0); left of the first column
    /// is the screen's own order. The selected row stays selected.
    fn resort(&mut self, step: i8) {
        if !sortable(self.screen) {
            self.status = "this screen keeps its own order".into();
            return;
        }
        let Some(r) = self.rows() else { return };
        let keep = self.shown(&r.rows).get(self.selected).map(|x| (*x).clone());
        let cols = r.head.len();
        let i = idx(self.screen);
        self.sort[i] = match (self.sort[i], step) {
            (None, 1) => Some((0, false)),
            (None, 0) => Some((0, true)),
            (None, _) => None,
            (Some((c, d)), 0) => Some((c, !d)),
            (Some((c, d)), 1) => Some(((c + 1).min(cols.saturating_sub(1)), d)),
            (Some((0, _)), _) => None,
            (Some((c, d)), _) => Some((c - 1, d)),
        };
        self.status = match self.sort[i] {
            Some((c, d)) => format!(
                "sorted by {} {}",
                r.head.get(c).copied().unwrap_or("?"),
                if d { "high to low" } else { "low to high" }
            ),
            None => "the screen's own order".into(),
        };
        if let Some(k) = keep {
            self.selected = self
                .shown(&r.rows)
                .iter()
                .position(|x| **x == k)
                .unwrap_or(0);
        }
    }

    fn visible_len(&self) -> usize {
        self.rows().map_or(0, |r| self.shown(&r.rows).len())
    }

    fn done(&mut self, d: Done) {
        self.outstanding = self.outstanding.saturating_sub(1);
        let asked = match d {
            Done::Me(_) | Done::Fetched(..) | Done::Browse { .. } => Asked::default(),
            _ => self.asked.pop_front().unwrap_or_default(),
        };
        if self.in_front() && d.opens(asked.typed.is_some()) {
            self.status = "the panel's answer is here: it opens when this is closed".into();
            self.held.push_back((d, asked));
        } else {
            self.answer(d, asked);
        }
    }

    /// Acts on the answer to what was `asked`.
    fn answer(&mut self, d: Done, asked: Asked) {
        match d {
            // Unknown (an older panel, an error): every command is shown
            // and the API answers for it.
            Done::Me(r) => {
                self.perms = r.ok().and_then(|v| {
                    v["permissions"].as_array().map(|a| {
                        a.iter()
                            .filter_map(|p| p.as_str().map(str::to_owned))
                            .collect()
                    })
                });
            }
            Done::Fetched(s, generation, r) => {
                let i = idx(s);
                if generation != self.generation[i] {
                    return;
                }
                self.in_flight[i] = false;
                self.fetched[i] = Some(Instant::now());
                // The traffic screen's rates need the reading before.
                let r = match (s, r, &self.data[i]) {
                    // A live reading is no base for polled rates.
                    (Screen::Traffic, Ok(mut v), Data::Ready(old)) if old["live"] != true => {
                        let mut old = old.clone();
                        if let Some(o) = old.as_object_mut() {
                            o.remove("previous");
                        }
                        v["previous"] = old;
                        Ok(v)
                    }
                    (_, r, _) => r,
                };
                if let (Screen::Overview | Screen::Upstreams, Ok(v)) = (s, &r) {
                    self.record_rates(v, Instant::now());
                }
                match &r {
                    Ok(_) => self.conn = (Some(Instant::now()), None),
                    // The Inspector's questions and screens the token may
                    // not read say nothing about the connection.
                    Err(e) if s != Screen::Inspector && !e.contains("HTTP 403") => {
                        self.conn.1 = Some(e.clone());
                    }
                    Err(_) => {}
                }
                match (r, &self.data[i]) {
                    (Ok(v), _) => {
                        self.data[i] = Data::Ready(v);
                        self.good_at[i] = Some(Instant::now());
                        self.stale[i] = false;
                    }
                    // Keep showing the last good data, marked stale in the
                    // screen title; retried at the screen's interval. The
                    // Inspector's answer belongs to its question: a failed
                    // new question replaces it.
                    (Err(e), Data::Ready(_)) if s != Screen::Inspector => {
                        self.stale[i] = true;
                        // A background read for a badge stays quiet.
                        if s == self.screen {
                            self.status = format!("refresh failed: {e}");
                        }
                    }
                    (Err(e), _) => self.data[i] = Data::Failed(e),
                }
                self.selected = self.selected.min(self.visible_len().saturating_sub(1));
                if s == Screen::Certificates {
                    self.has_it_arrived();
                }
                if s == self.screen
                    && let Some(c) = self.waiting.take()
                {
                    self.status.clear();
                    if matches!(self.data[i], Data::Ready(_)) {
                        self.run(c);
                    }
                }
            }
            Done::Opens(site, preview) => {
                let site = Some(site);
                self.answer(*preview, Asked { site, ..asked });
            }
            Done::Warned(before, preview) => {
                self.answer(*preview, asked);
                if let Some(c) = &mut self.confirm {
                    let head = ["", "Warnings that were there before:"].map(String::from);
                    let lines = head.into_iter().chain(before);
                    c.changes.extend(lines.map(DiffLine::remark));
                }
            }
            Done::Preview {
                title,
                pending,
                base,
                changes,
                notes,
            } => match changes {
                Ok(c) => {
                    let mut lines: Vec<String> = notes;
                    if let Some(Typed::Text(t)) = &asked.typed
                        && let Some(v) = t.meanwhile
                    {
                        lines.push(format!(
                            "Version {v} changed {} while you edited it: what your text sets back is in this list.",
                            t.scope.describe()
                        ));
                    }
                    if c.is_empty() {
                        if !lines.is_empty() {
                            lines.push(String::new());
                        }
                        lines.push("no differences from the running configuration".into());
                    }
                    // Esc returns to what was typed; an applied change
                    // closes it.
                    self.parked = asked;
                    self.confirm = Some(Confirm {
                        changes: DiffLine::of_changes(&c),
                        scroll: 0,
                        title: format!("{title} ({} changes)", c.len()),
                        lines,
                        pending,
                        base,
                    });
                }
                Err(e) => self.refused(asked.typed, e),
            },
            Done::Refused(e) => self.refused(asked.typed, e),
            Done::Said(r) => {
                match r {
                    Ok(said) => self.status = said,
                    Err(e) => self.refused(asked.typed, e),
                }
                for sc in Screen::ALL {
                    self.invalidate(sc);
                }
            }
            Done::Ask(r) => match r {
                Ok(c) => {
                    self.parked = asked;
                    self.confirm = Some(c);
                }
                Err(e) => self.refused(asked.typed, e),
            },
            Done::Changed(r) => {
                let ok = r.is_ok();
                match r {
                    Ok(v) => {
                        self.status = format!("applied; running version {}", s(&v["version"]));
                    }
                    Err(e) => {
                        // A 409 names the newer version: the form keeps what
                        // was typed; refresh and apply it again. The panel's
                        // and the gateway's own answers already say so.
                        let says_what_to_do = e.contains("reload") || e.contains("again");
                        let why = if e.contains("409") && !says_what_to_do {
                            format!(
                                "{e} · another client changed the configuration: Esc, r to refresh, and apply again"
                            )
                        } else {
                            e.clone()
                        };
                        self.refused(asked.typed, why);
                        self.status = e;
                    }
                }
                if let Some(site) = asked.site.filter(|_| ok) {
                    self.site_applied(site);
                }
                for sc in Screen::ALL {
                    self.invalidate(sc);
                }
                // Whoever went on to something else meanwhile stays there.
                match asked.follow.filter(|_| ok && !self.in_front()) {
                    Some(Follow::App(route)) => {
                        self.status
                            .push_str(" · set the new route up for an application, or Esc to skip");
                        self.open_app_form_for(route);
                    }
                    Some(Follow::Order(route)) => {
                        if self.send(Job::Config(Then::Order(route))) {
                            self.status.push_str(" · opening the middleware order…");
                        }
                    }
                    _ => {}
                }
            }
            Done::Config(then, r) => match r {
                Ok((base, doc)) => self.with_config(then, base, doc, asked.typed),
                Err(e) => self.refused(asked.typed, e),
            },
            Done::Browse {
                generation,
                roots,
                answer,
            } => {
                if generation != self.picker_generation {
                    return;
                }
                let Some(p) = &mut self.picker else { return };
                let action = if roots {
                    p.roots(answer)
                } else {
                    p.listing(answer);
                    picker::Action::None
                };
                self.picker_action(action);
            }
            Done::Show(r) => match r {
                Ok(v) => {
                    self.status.clear();
                    self.viewer = Some(v);
                    // Closing the labels returns to their form, to change
                    // it and build again; any other form shown an answer is
                    // done.
                    self.parked = asked
                        .typed
                        .filter(|t| matches!(t, Typed::Form(f) if f.kind == FormKind::Labels))
                        .into();
                }
                Err(e) => self.refused(asked.typed, e),
            },
        }
    }

    /// Opens what a fetched configuration was asked for; `typed`: the form
    /// that names the file of an export or an import, or a text that goes
    /// on.
    fn with_config(&mut self, then: Then, base: Option<i64>, doc: Value, typed: Option<Typed>) {
        if !doc.is_object() {
            self.refused(typed, "no configuration is applied yet".into());
            return;
        }
        match then {
            Then::UpstreamForm(id) => {
                let id = match id {
                    Some(shown) => match find_id(&doc["upstreams"], &shown) {
                        Some(id) => Some(id),
                        None => {
                            self.status = format!(
                                "upstream {} is not in the configuration (it may come from another provider)",
                                sanitize(&shown)
                            );
                            return;
                        }
                    },
                    None => None,
                };
                let Some(fields) = build::upstream_form(&doc, id.as_deref()) else {
                    self.status = "that upstream is no longer in the configuration".into();
                    return;
                };
                let mut f = Form::new(
                    match &id {
                        Some(id) => format!("Edit upstream {}", sanitize(id)),
                        None => "New upstream".into(),
                    },
                    fields,
                    FormKind::Upstream,
                    base,
                    doc,
                )
                .choices(vec![
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    build::BALANCING.map(String::from).to_vec(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    ["", "on", "5/30"].map(String::from).to_vec(),
                ]);
                f.original = id;
                self.form = Some(f);
            }
            Then::UpstreamDelete(shown) => {
                let Some(id) = find_id(&doc["upstreams"], &shown) else {
                    self.status = format!(
                        "upstream {} is not in the configuration (it may come from another provider)",
                        sanitize(&shown)
                    );
                    return;
                };
                match build::without_upstream(&doc, &id) {
                    Ok(new) => {
                        let job = Job::PreviewChange {
                            title: format!("Delete upstream {}?", sanitize(&id)),
                            base,
                            old: doc,
                            new,
                            note: format!("terminal: delete upstream {id}"),
                        };
                        if self.send(job) {
                            self.status = "checking the change…".into();
                        }
                    }
                    Err(e) => self.status = e,
                }
            }
            Then::Editor(scope) => {
                let scope = match scope {
                    Scope::Upstream(shown) => match find_id(&doc["upstreams"], &shown) {
                        Some(id) => Scope::Upstream(id),
                        None => {
                            self.status = format!(
                                "upstream {} is not in the configuration",
                                sanitize(&shown)
                            );
                            return;
                        }
                    },
                    other => other,
                };
                match editable(&doc, &scope) {
                    Ok(now) => {
                        let (text, meanwhile) = match typed {
                            // On top of what runs now, or a version that came
                            // first would refuse it for good.
                            Some(Typed::Text(t)) => {
                                let same = build::scope_value(&t.document, &scope)
                                    == build::scope_value(&doc, &scope);
                                (t.text, if same { t.meanwhile } else { base })
                            }
                            _ => (zeroize::Zeroizing::new(now), None),
                        };
                        self.status = format!("editing {} in $EDITOR…", scope.describe());
                        self.edit = Some(EditRequest {
                            scope,
                            base,
                            document: doc,
                            text,
                            meanwhile,
                        });
                    }
                    Err(e) => self.status = e,
                }
            }
            Then::Export(path) => {
                let out = build::redacted(&doc);
                let r = serde_json::to_vec_pretty(&out)
                    .map_err(|e| e.to_string())
                    .and_then(|mut b| {
                        b.push(b'\n');
                        build::write_new_private(&path, &b)
                    });
                match r {
                    Ok(()) => {
                        self.status = format!(
                            "exported version {} to {} (mode 600){}",
                            base.map_or("-".into(), |b| b.to_string()),
                            sanitize(&path.display().to_string()),
                            if out == doc {
                                ""
                            } else {
                                "; left out: basic-auth hashes, API key hashes, request header values and the keys of list addresses. Only an import on this server puts them back"
                            }
                        );
                    }
                    Err(e) => self.refused(typed, e),
                }
            }
            Then::Import(path) => {
                let r = build::read_regular(&path, build::MAX_CONFIG_FILE)
                    .and_then(|b| build::parse_config_text(&b, &doc));
                match r {
                    Ok(new) if new == doc => {
                        self.status =
                            "the file holds the running configuration; nothing to import".into();
                    }
                    Ok(new) => {
                        let name = sanitize(
                            &path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        let job = Job::PreviewChange {
                            title: format!("Import {name}?"),
                            base,
                            old: doc,
                            new,
                            note: format!("terminal: import {name}"),
                        };
                        if self.send_for(typed, job) {
                            self.status = "checking the imported configuration…".into();
                        }
                    }
                    Err(e) => self.refused(typed, e),
                }
            }
            Then::Order(route) => match order_rows(&doc, &route) {
                Ok(rows) if rows.is_empty() => {
                    self.status = "applied; this route has no middleware left to order".into();
                }
                Ok(rows) => {
                    self.order = Some(OrderEditor {
                        route,
                        rows,
                        at: 0,
                        scroll: None,
                        base,
                        document: doc,
                    });
                }
                Err(e) => self.status = e,
            },
        }
    }

    /// The text back from `$EDITOR` (or why there is none): parsed, its
    /// redacted values restored, validated and previewed.
    pub fn edited(&mut self, req: EditRequest, r: Result<zeroize::Zeroizing<String>, String>) {
        let unchanged = |text: &str| {
            editable(&req.document, &req.scope).is_ok_and(|was| was.trim() == text.trim())
        };
        let text = match r {
            Ok(t) => t,
            // The text it was opened with is still there: one's own, when
            // this was not the first time.
            Err(e) => {
                let own = !unchanged(&req.text);
                self.refused(own.then_some(Typed::Text(req)), e);
                return;
            }
        };
        if unchanged(&text) {
            self.status = format!("{} unchanged; nothing to apply", req.scope.describe());
            return;
        }
        let built = serde_json::from_str::<Value>(&text)
            .map_err(|e| format!("not JSON: {e}; nothing was changed"))
            .and_then(|edited| {
                let original = build::scope_value(&req.document, &req.scope)?;
                let edited = build::restore_redacted(&edited, &original)?;
                build::with_scope_value(&req.document, &req.scope, edited)
            });
        match built {
            Ok(new) if new == req.document => {
                self.status = format!("{} unchanged; nothing to apply", req.scope.describe());
            }
            Ok(new) => {
                let what = req.scope.describe();
                let job = Job::PreviewChange {
                    title: format!("Apply the edit of {what}?"),
                    base: req.base,
                    old: req.document.clone(),
                    new,
                    note: format!("terminal: edited {what}"),
                };
                let typed = Typed::Text(EditRequest { text, ..req });
                if self.send_for(typed, job) {
                    self.status = "checking the edit…".into();
                }
            }
            Err(e) => self.refused(Some(Typed::Text(EditRequest { text, ..req })), e),
        }
    }

    /// Asks whether to go on with a text that was not applied, so that a
    /// wrong comma does not cost all of it.
    fn edit_again(&mut self, edit: EditRequest, why: &str) {
        self.confirm_apply = true;
        self.confirm = Some(Confirm {
            title: format!("Edit {} again?", edit.scope.describe()),
            lines: vec![
                why.to_owned(),
                String::new(),
                "The editor opens with your text, not with the running one.".into(),
            ],
            changes: Vec::new(),
            scroll: 0,
            base: edit.base,
            pending: Pending::Edit(edit),
        });
    }

    fn run(&mut self, c: Command) -> bool {
        // Chosen on another screen, a command goes to its own first.
        if let Some((home, on_a_row)) = place(&c)
            && home != self.screen
            && !(c == Command::BuildMiddleware && self.screen == Screen::Middleware)
        {
            self.go(home);
            if on_a_row {
                self.status = format!("select one here, then press {}", shortcut(&c));
                return false;
            }
            if !matches!(self.data[idx(home)], Data::Ready(_)) {
                self.status = "loading…".into();
                self.waiting = Some(c);
                return false;
            }
        }
        match c {
            Command::Go(s) => self.go(s),
            Command::Refresh => self.invalidate(self.screen),
            Command::Quit => return true,
            Command::RollbackSelected => self.rollback_selected(),
            Command::Undo => self.undo(),
            Command::NewRoute => self.open_route_form(false),
            Command::AddDomain => self.open_domain_form(),
            Command::SetUpApp => self.open_app_form(),
            Command::EditRoute => self.open_route_form(true),
            Command::OrderRoute => self.open_order(),
            Command::DeleteRoute => self.delete_selected_route(),
            Command::ImportCertificate => self.open_import_form(),
            Command::RenewCertificate => self.renew_selected(),
            Command::PurgeCache => self.open_purge_form(),
            Command::ApplySet => self.open_set_form(false),
            Command::DeleteSet => self.open_set_form(true),
            Command::FixFinding => self.fix_selected_finding(),
            Command::SyncNodes => self.sync_nodes(),
            Command::ServeRelease => self.open_serve_form(),
            Command::Inspect => self.open_inspect_form(),
            Command::RouteContainer => self.open_container_route(),
            Command::ContainerLabels => self.open_labels(),
            Command::BuildMiddleware => self.open_middleware_pick(),
            Command::EditSelected => self.edit_selected(),
            Command::EditWhole => {
                self.config_then(Then::Editor(Scope::Whole), "opening the editor…")
            }
            Command::ExportConfig => self.open_path_form(FormKind::Export),
            Command::ImportConfig => self.open_path_form(FormKind::ImportConfig),
            Command::Migrate => self.open_migrate_form(),
            Command::NewUpstream => self.upstream_then(false, |_| Then::UpstreamForm(None)),
            Command::EditUpstream => self.upstream_then(true, Then::UpstreamForm),
            Command::DeleteUpstream => {
                self.upstream_then(true, |id| Then::UpstreamDelete(id.unwrap_or_default()));
            }
            Command::Canary => self.open_rollout_form(),
            Command::CreateSite => self.open_site_create(),
            Command::UploadRelease => self.open_upload_form(),
            Command::DeleteRelease => self.delete_selected_release(),
            Command::InviteNode => self.open_invite_form(),
            Command::RemoveNode => self.remove_selected_node(),
        }
        false
    }

    /// Fetches the running document, then opens what `then` names.
    fn config_then(&mut self, then: Then, doing: &str) {
        if self.send(Job::Config(then)) {
            self.status = doing.into();
        }
    }

    /// The row selected on the screen in front, as shown.
    fn selected_cells(&self) -> Option<Vec<String>> {
        let r = self.rows()?;
        self.shown(&r.rows).get(self.selected).map(|r| (*r).clone())
    }

    /// The selected upstream's id on the Upstreams screen (from the
    /// gateway's status, which names the configuration's upstreams).
    fn selected_upstream(&self) -> Option<String> {
        let Data::Ready(v) = &self.data[idx(Screen::Upstreams)] else {
            return None;
        };
        let row = self.selected_cells()?;
        arr(&v["upstreams"])
            .filter_map(|u| u["id"].as_str())
            .find(|id| sanitize(id) == row[0])
            .map(str::to_owned)
    }

    /// Runs an upstream workflow on the Upstreams screen; `selected`: it
    /// needs the selected upstream.
    fn upstream_then(&mut self, selected: bool, then: impl FnOnce(Option<String>) -> Then) {
        if self.screen != Screen::Upstreams {
            self.status = "upstreams are changed on the Upstreams screen".into();
            return;
        }
        let id = if selected {
            match self.selected_upstream() {
                Some(id) => Some(id),
                None => {
                    self.status = "no upstream selected".into();
                    return;
                }
            }
        } else {
            None
        };
        self.config_then(then(id), "reading the configuration…");
    }

    fn open_rollout_form(&mut self) {
        if self.screen != Screen::Upstreams {
            self.status = "canary rollouts start on the Upstreams screen".into();
            return;
        }
        let Some(id) = self.selected_upstream() else {
            self.status = "no upstream selected".into();
            return;
        };
        self.form = Some(
            Form::new(
                format!("Canary rollout on {}", sanitize(&id)),
                build::ROLLOUT_FIELDS
                    .iter()
                    .copied()
                    .zip(["set", "10", ""].map(String::from))
                    .collect(),
                FormKind::Rollout(id),
                None,
                Value::Null,
            )
            .choices(vec![
                ["set", "promote", "abort"].map(String::from).to_vec(),
                ["1", "5", "10", "25", "50", "100"]
                    .map(String::from)
                    .to_vec(),
            ]),
        );
    }

    /// The selected container's entry on the Containers screen.
    fn selected_container(&self) -> Option<Value> {
        let Data::Ready(v) = &self.data[idx(Screen::Containers)] else {
            return None;
        };
        let row = self.selected_cells()?;
        arr(&v["containers"])
            .find(|c| c["name"].as_str().is_some_and(|n| sanitize(n) == row[0]))
            .cloned()
    }

    fn open_container_route(&mut self) {
        if self.screen != Screen::Containers {
            self.status = "containers are routed from the Containers screen".into();
            return;
        }
        let Some(c) = self.selected_container() else {
            self.status = "no container selected".into();
            return;
        };
        let (ports, networks) = build::container_places(&c);
        let port = ports.first().cloned().unwrap_or_else(|| "80".into());
        let network = networks.first().cloned().unwrap_or_default();
        let mut questions = vec![
            ask(df::DOMAIN, "", &[]),
            (build::CONTAINER_PORT, port, ports),
            (build::CONTAINER_NETWORK, network, networks),
        ];
        questions.extend(self.domain_questions());
        self.form = Some(Form::asking(
            format!("Route a domain to {}", s(&c["name"])),
            questions,
            FormKind::ContainerRoute(c),
            None,
            Value::Null,
        ));
    }

    /// What is asked about every domain after where it leads.
    fn domain_questions(&self) -> Vec<Question> {
        let mut questions = vec![ask(df::HTTPS, "yes", &["yes", "no"])];
        questions.extend(self.acme_questions());
        questions.push(ask(df::CANONICAL, "auto", &build::CANONICAL));
        questions.push(ask(df::STATUS, "308", &["308", "301", "302", "307"]));
        questions
    }

    /// The label builder for the selected container, or for a service
    /// typed in (any screen but Containers, or nothing selected).
    fn open_labels(&mut self) {
        let c = (self.screen == Screen::Containers)
            .then(|| self.selected_container())
            .flatten();
        let port = c
            .as_ref()
            .and_then(|c| match c["ports"].as_array() {
                Some(p) if p.len() > 1 => p.first().map(|x| x.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        let network = c
            .as_ref()
            .and_then(|c| c["networks"].as_object())
            .filter(|m| m.len() > 1)
            .and_then(|m| m.keys().next().cloned())
            .unwrap_or_default();
        let title = match &c {
            Some(c) => format!("Labels for {}", s(&c["name"])),
            None => "Labels for a service".into(),
        };
        self.form = Some(
            Form::new(
                title,
                build::LABEL_FIELDS
                    .iter()
                    .copied()
                    .zip([
                        String::new(),
                        port,
                        String::new(),
                        "no".into(),
                        "auto".into(),
                        network,
                        // The panel's default: compressed responses.
                        "yes".into(),
                        "none".into(),
                    ])
                    .collect(),
                FormKind::Labels,
                None,
                Value::Null,
            )
            .choices(build::label_choices(c.as_ref())),
        );
    }

    /// The selected route with the document and version it is in, on the
    /// Routes or Middleware screen.
    fn route_context(&self) -> Option<(String, Value, Option<i64>)> {
        match self.screen {
            Screen::Routes => {
                let id = self.selected_route()?;
                let (doc, base) = self.routes_document()?;
                Some((id, doc.clone(), base))
            }
            Screen::Middleware => {
                let Data::Ready(v) = &self.data[idx(Screen::Middleware)] else {
                    return None;
                };
                let row = self.selected_cells()?;
                let doc = &v["config"]["document"];
                let id = find_id(&doc["routes"], &row[0])?;
                Some((id, doc.clone(), v["config"]["version"].as_i64()))
            }
            _ => None,
        }
    }

    fn open_middleware_pick(&mut self) {
        if !matches!(self.screen, Screen::Routes | Screen::Middleware) {
            self.status = "middlewares are built on the Routes or Middleware screen".into();
            return;
        }
        let Some((route, doc, base)) = self.route_context() else {
            self.status = "no route selected (or the configuration is not loaded yet)".into();
            return;
        };
        self.form = Some(
            Form::new(
                format!("Middleware of route {}", sanitize(&route)),
                build::MW_PICK_FIELDS
                    .iter()
                    .copied()
                    .zip(["rate_limit", "no"].map(String::from))
                    .collect(),
                FormKind::MiddlewarePick(route),
                base,
                doc,
            )
            .choices(vec![
                MwKind::ALL.map(|k| k.name().to_owned()).to_vec(),
                ["no", "yes"].map(String::from).to_vec(),
            ]),
        );
    }

    /// The editor on the selected item: a route (Routes), an upstream
    /// (Upstreams), a route's middlewares (Middleware), or the whole
    /// configuration elsewhere.
    fn edit_selected(&mut self) {
        let scope = match self.screen {
            Screen::Routes => self.selected_route().map(Scope::Route),
            Screen::Middleware => self.route_context().map(|(id, ..)| Scope::Middlewares(id)),
            Screen::Upstreams => self.selected_upstream().map(Scope::Upstream),
            _ => Some(Scope::Whole),
        };
        match scope {
            Some(scope) => self.config_then(Then::Editor(scope), "opening the editor…"),
            None => self.status = "nothing selected".into(),
        }
    }

    fn open_path_form(&mut self, kind: FormKind) {
        let (title, label) = match kind {
            FormKind::Export => ("Export the configuration", build::EXPORT_FIELDS[0]),
            _ => (
                "Import a configuration file",
                build::IMPORT_CONFIG_FIELDS[0],
            ),
        };
        self.form = Some(Form::new(
            title.into(),
            vec![(label, String::new())],
            kind,
            None,
            Value::Null,
        ));
    }

    fn open_migrate_form(&mut self) {
        let [source, file, tenant] = build::MIGRATE_FIELDS;
        let mut questions = vec![
            ask(source, "nginx", &["nginx", "traefik", "caddy"]),
            ask(file, "", &[]),
            ask(tenant, "", &[]),
        ];
        questions.extend(self.acme_questions());
        self.form = Some(Form::asking(
            "Migrate from another proxy".into(),
            questions,
            FormKind::Migrate,
            None,
            Value::Null,
        ));
    }

    /// The questions about automatic certificates, unless the running
    /// configuration has them. The latest reading of it says so, not one
    /// from before the last change; without one they are asked.
    fn acme_questions(&self) -> Vec<Question> {
        let running = Screen::ALL
            .iter()
            .map(|s| idx(*s))
            .filter(|i| self.fetched[*i].is_some())
            .filter_map(|i| {
                let Data::Ready(v) = &self.data[i] else {
                    return None;
                };
                [&v["document"], &v["config"]["document"]]
                    .into_iter()
                    .find(|d| d.is_object())
                    .map(|d| (self.good_at[i], d))
            })
            .max_by_key(|(at, _)| *at);
        if running.is_some_and(|(_, d)| d["acme"].is_object()) {
            return Vec::new();
        }
        terms_questions()
    }

    fn open_site_create(&mut self) {
        if self.screen != Screen::Sites {
            self.status = "sites are created on the Sites screen".into();
            return;
        }
        self.form = Some(Form::new(
            "Create a static site".into(),
            vec![(build::SITE_FIELDS[0], String::new())],
            FormKind::SiteCreate,
            None,
            Value::Null,
        ));
    }

    /// The selected row on the Sites screen: (site, release when the row
    /// is one).
    fn selected_site_row(&self) -> Option<(String, Option<String>)> {
        let Data::Ready(v) = &self.data[idx(Screen::Sites)] else {
            return None;
        };
        let row = self.selected_cells()?;
        let site = arr(&v["sites"]["sites"])
            .find(|x| x["name"].as_str().is_some_and(|n| sanitize(n) == row[0]))?;
        let release = arr(&site["releases"])
            .find(|r| r["id"].as_str().is_some_and(|id| sanitize(id) == row[1]))
            .and_then(|r| r["id"].as_str())
            .map(str::to_owned);
        Some((site["name"].as_str()?.to_owned(), release))
    }

    fn open_upload_form(&mut self) {
        if self.screen != Screen::Sites {
            self.status = "releases are uploaded on the Sites screen".into();
            return;
        }
        let site = self.selected_site_row().map(|(s, _)| s).unwrap_or_default();
        self.form = Some(Form::new(
            "Upload a site release".into(),
            build::UPLOAD_FIELDS
                .iter()
                .copied()
                .zip([site, String::new()])
                .collect(),
            FormKind::Upload,
            None,
            Value::Null,
        ));
    }

    /// Asks before deleting the selected release (or a site without
    /// releases); the API refuses one that is served.
    fn delete_selected_release(&mut self) {
        if self.screen != Screen::Sites {
            self.status = "releases are deleted on the Sites screen".into();
            return;
        }
        let Some((site, release)) = self.selected_site_row() else {
            self.status = "select a release first".into();
            return;
        };
        let (title, path, done) = match &release {
            Some(r) => (
                format!("Delete release {} of {}?", sanitize(r), sanitize(&site)),
                format!(
                    "/api/v1/sites/{}/releases/{}",
                    build::segment(&site),
                    build::segment(r)
                ),
                format!("deleted release {} of {}", sanitize(r), sanitize(&site)),
            ),
            None => (
                format!("Delete site {}?", sanitize(&site)),
                format!("/api/v1/sites/{}", build::segment(&site)),
                format!("deleted site {}", sanitize(&site)),
            ),
        };
        self.confirm = Some(Confirm {
            changes: Vec::new(),
            scroll: 0,
            title,
            lines: vec![
                "Its files are removed from the sites folder.".into(),
                "The panel refuses while the running configuration serves it.".into(),
                "This cannot be undone.".into(),
            ],
            pending: Pending::Call {
                method: Method::DELETE,
                path,
                body: None,
                doing: "deleting…".into(),
                done,
            },
            base: None,
        });
    }

    fn open_invite_form(&mut self) {
        if self.screen != Screen::Nodes {
            self.status = "nodes are invited on the Nodes screen".into();
            return;
        }
        self.form = Some(Form::new(
            "Invite a remote gateway node".into(),
            build::INVITE_FIELDS
                .iter()
                .map(|l| (*l, String::new()))
                .collect(),
            FormKind::Invite,
            None,
            Value::Null,
        ));
    }

    /// Asks before removing the selected node, or withdrawing an invite.
    fn remove_selected_node(&mut self) {
        if self.screen != Screen::Nodes {
            self.status = "nodes are removed on the Nodes screen".into();
            return;
        }
        let Data::Ready(v) = &self.data[idx(Screen::Nodes)] else {
            self.status = "the Nodes screen has not loaded yet".into();
            return;
        };
        let Some(row) = self.selected_cells() else {
            self.status = "no node selected".into();
            return;
        };
        let invite = row[1] == "invite";
        let list = if invite { &v["invites"] } else { &v["nodes"] };
        let Some(name) = arr(list)
            .filter_map(|n| n["name"].as_str())
            .find(|n| sanitize(n) == row[0])
            .map(str::to_owned)
        else {
            self.status = "no node selected".into();
            return;
        };
        let shown = sanitize(&name);
        self.confirm = Some(Confirm {
            changes: Vec::new(),
            scroll: 0,
            title: if invite {
                format!("Withdraw the invite for {shown}?")
            } else {
                format!("Remove node {shown}?")
            },
            lines: if invite {
                vec![
                    "Its code stops working at once; nothing was enrolled with it.".into(),
                    "A new invite is needed to add this node.".into(),
                ]
            } else {
                vec![
                    "The panel stops feeding it; a remote node's certificates are".into(),
                    "revoked at once. The node keeps serving its last configuration.".into(),
                    "Enrolling it again needs a new invite.".into(),
                ]
            },
            pending: Pending::Call {
                method: Method::DELETE,
                path: format!("/api/v1/nodes/{}", build::segment(&name)),
                body: None,
                doing: "removing…".into(),
                done: if invite {
                    format!("invite for {shown} withdrawn")
                } else {
                    format!("node {shown} removed")
                },
            },
            base: None,
        });
    }

    /// Opens the folder picker on the form's field, when it takes one.
    fn open_picker(&mut self) {
        let Some(f) = &self.form else { return };
        if !f.folders.contains(&f.at) {
            self.status = "this field does not take a server folder".into();
            return;
        }
        self.picker = Some(picker::Picker::new(f.at));
        self.picker_action(picker::Action::LoadRoots);
    }

    fn picker_action(&mut self, a: picker::Action) {
        let at = match a {
            picker::Action::None => return,
            picker::Action::Close => {
                self.picker = None;
                return;
            }
            picker::Action::Choose(path) => {
                if let (Some(p), Some(f)) = (self.picker.take(), self.form.as_mut())
                    && let Some(field) = f.fields.get_mut(p.field)
                {
                    field.1 = path;
                }
                return;
            }
            picker::Action::LoadRoots => None,
            picker::Action::Load { root, path } => Some((root, path)),
        };
        self.picker_generation += 1;
        let generation = self.picker_generation;
        if let Some(p) = &mut self.picker {
            p.view = picker::View::Loading;
        }
        self.send(Job::Browse { generation, at });
    }

    /// The Routes screen's document and its version, when loaded.
    fn routes_document(&self) -> Option<(&Value, Option<i64>)> {
        match &self.data[idx(Screen::Routes)] {
            Data::Ready(v) if v["document"].is_object() => {
                Some((&v["document"], v["version"].as_i64()))
            }
            _ => None,
        }
    }

    /// The id of the selected route on the Routes screen.
    fn selected_route(&self) -> Option<String> {
        let Data::Ready(v) = &self.data[idx(Screen::Routes)] else {
            return None;
        };
        let doc = &v["document"];
        let all = rows(Screen::Routes, v);
        let row = self.shown(&all.rows).get(self.selected)?.first()?.clone();
        // Rows hold sanitized ids; map back to the document's own id.
        arr(&doc["routes"])
            .filter_map(|r| r["id"].as_str())
            .find(|id| sanitize(id) == row)
            .map(str::to_owned)
    }

    fn open_route_form(&mut self, edit: bool) {
        if self.screen != Screen::Routes {
            self.status = "routes are changed on the Routes screen".into();
            return;
        }
        let Some((doc, base)) = self.routes_document() else {
            self.status = "the configuration is not loaded yet".into();
            return;
        };
        let original = if edit {
            match self.selected_route() {
                Some(id) => Some(id),
                None => {
                    self.status = "no route selected".into();
                    return;
                }
            }
        } else {
            None
        };
        let Some(fields) = route_form(doc, original.as_deref()) else {
            self.status = "that route is no longer in the configuration; refresh".into();
            return;
        };
        self.form = Some(
            Form {
                title: match &original {
                    Some(id) => format!("Edit route {}", sanitize(id)),
                    None => "New route".into(),
                },
                fields,
                at: 0,
                original,
                kind: FormKind::Route,
                base,
                document: doc.clone(),
                choices: Vec::new(),
                folders: Vec::new(),
                secret: None,
                error: None,
                too_long: None,
                cursor: None,
            }
            .choices(route_choices(doc))
            .folder(rf::ROOT),
        );
        if let Some(f) = self.form.as_mut() {
            f.sync();
        }
    }

    fn open_app_form(&mut self) {
        if self.screen != Screen::Routes {
            self.status = "applications are set up on the Routes screen".into();
            return;
        }
        let Some(route) = self.selected_route() else {
            self.status = "select a route first".into();
            return;
        };
        if self.routes_document().is_none() {
            self.status = "the configuration is not loaded yet".into();
            return;
        }
        self.open_app_form_for(route);
    }

    /// The application preset form for `route`; the preset engine plans on
    /// the running document, so no copy is needed here.
    fn open_app_form_for(&mut self, route: String) {
        self.form = Some(
            Form::new(
                format!("Set up route {} for an application", sanitize(&route)),
                APP_FIELDS.iter().map(|l| (*l, String::new())).collect(),
                FormKind::App(route),
                None,
                Value::Null,
            )
            .choices(vec![
                [
                    "wordpress",
                    "woocommerce",
                    "laravel",
                    "node",
                    "spa",
                    "static",
                ]
                .map(String::from)
                .to_vec(),
            ])
            .folder(1),
        );
    }

    fn open_domain_form(&mut self) {
        if self.screen != Screen::Routes {
            self.status = "domains are added on the Routes screen".into();
            return;
        }
        let Some((doc, base)) = self.routes_document() else {
            self.status = "the configuration is not loaded yet".into();
            return;
        };
        let mut questions = vec![ask(df::DOMAIN, "", &[]), ask(df::TARGET, "", &[])];
        // Empty first: most new domains have a new target.
        let there: Vec<String> = std::iter::once("")
            .chain(site_upstreams(doc))
            .map(str::to_owned)
            .collect();
        if there.len() > 1 {
            questions.push((df::UPSTREAM, String::new(), there));
        }
        questions.extend(self.domain_questions());
        questions.push(ask(df::REDIRECT, "", &[]));
        questions.push(ask(df::KEEP, "path", &["path", "query", "none"]));
        self.form = Some(
            Form::asking(
                "Add a domain".into(),
                questions,
                FormKind::Domain,
                base,
                doc.clone(),
            )
            .folder(1),
        );
    }

    /// The selected inventory row: (name, source).
    fn selected_certificate(&self) -> Option<(String, String)> {
        let Data::Ready(v) = &self.data[idx(Screen::Certificates)] else {
            return None;
        };
        let all = rows(Screen::Certificates, v);
        let row: Vec<String> = (*self.shown(&all.rows).get(self.selected)?).clone();
        // Rows hold sanitized names; map back to the inventory's own.
        arr(v)
            .find(|c| c["name"].as_str().is_some_and(|n| sanitize(n) == row[0]))
            .map(|c| (s(&c["name"]), s(&c["source"])))
    }

    fn open_import_form(&mut self) {
        if self.screen != Screen::Certificates {
            self.status = "certificates are imported on the Certificates screen".into();
            return;
        }
        self.form = Some(Form {
            title: "Import a certificate".into(),
            fields: IMPORT_FIELDS
                .iter()
                .copied()
                .zip([
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    "no".into(),
                ])
                .collect(),
            at: 0,
            original: None,
            kind: FormKind::Import,
            base: None,
            document: Value::Null,
            choices: Vec::new(),
            folders: Vec::new(),
            secret: None,
            error: None,
            too_long: None,
            cursor: None,
        });
    }

    fn open_purge_form(&mut self) {
        if self.screen != Screen::Cache {
            self.status = "the cache is purged on the Cache screen".into();
            return;
        }
        self.form = Some(Form {
            title: "Purge the cache".into(),
            fields: PURGE_FIELDS
                .iter()
                .copied()
                .zip(["", "", "", "", "no", "no"].map(String::from))
                .collect(),
            at: 0,
            original: None,
            kind: FormKind::Purge,
            base: None,
            document: Value::Null,
            choices: Vec::new(),
            folders: Vec::new(),
            secret: None,
            error: None,
            too_long: None,
            cursor: None,
        });
    }

    /// The set form: apply a set to routes (prefilled with the selected
    /// route), or delete a set.
    fn open_set_form(&mut self, delete: bool) {
        if self.screen != Screen::Middleware {
            self.status = "middleware sets are used on the Middleware screen".into();
            return;
        }
        let Data::Ready(v) = &self.data[idx(Screen::Middleware)] else {
            self.status = "the Middleware screen has not loaded yet".into();
            return;
        };
        let first = arr(&v["sets"]["sets"])
            .next()
            .map(|x| s(&x["name"]))
            .unwrap_or_default();
        let route = {
            let all = rows(Screen::Middleware, v);
            self.shown(&all.rows)
                .get(self.selected)
                .map(|r| r[0].clone())
                .unwrap_or_default()
        };
        self.form = Some(if delete {
            Form {
                title: "Delete a middleware set".into(),
                fields: vec![(SET_FIELDS[0], first)],
                at: 0,
                original: None,
                kind: FormKind::SetDelete,
                base: None,
                document: Value::Null,
                choices: Vec::new(),
                folders: Vec::new(),
                secret: None,
                error: None,
                too_long: None,
                cursor: None,
            }
        } else {
            Form {
                title: "Apply a middleware set".into(),
                fields: vec![(SET_FIELDS[0], first), (SET_FIELDS[1], route)],
                at: 0,
                original: None,
                kind: FormKind::SetApply,
                base: None,
                document: Value::Null,
                choices: Vec::new(),
                folders: Vec::new(),
                secret: None,
                error: None,
                too_long: None,
                cursor: None,
            }
        });
    }

    /// Asks Doctor for the fix of the selected finding; nothing changes
    /// before the preview is confirmed.
    fn fix_selected_finding(&mut self) {
        if self.screen != Screen::Diagnostics {
            self.status = "Doctor findings are fixed on the Diagnostics screen".into();
            return;
        }
        let Data::Ready(v) = &self.data[idx(Screen::Diagnostics)] else {
            self.status = "Doctor has not run yet (r)".into();
            return;
        };
        let all = rows(Screen::Diagnostics, v);
        let Some(row) = self
            .shown(&all.rows)
            .get(self.selected)
            .map(|r| (*r).clone())
        else {
            self.status = "no finding selected".into();
            return;
        };
        // Rows hold sanitized text; map back to the report's own values.
        let Some(f) = arr(&v["report"]["findings"])
            .find(|f| sanitize(&s(&f["id"])) == row[1] && sanitize(&s(&f["subject"])) == row[2])
        else {
            self.status = "no finding selected".into();
            return;
        };
        if f["auto_fix"] != true {
            self.status = format!("{} has no automatic fix: {}", row[1], s(&f["fix"]));
            return;
        }
        let Some(base) = v["version"].as_i64() else {
            self.status = "no running version to fix".into();
            return;
        };
        let job = Job::DoctorPreview {
            base,
            id: f["id"].as_str().unwrap_or_default().to_owned(),
            subject: f["subject"].as_str().unwrap_or_default().to_owned(),
        };
        if self.send(job) {
            self.status = "asking Doctor for the fix…".into();
        }
    }

    /// Opens the sync confirmation for the nodes on screen.
    fn sync_nodes(&mut self) {
        if self.screen != Screen::Nodes {
            self.status = "nodes are synced on the Nodes screen".into();
            return;
        }
        let Data::Ready(v) = &self.data[idx(Screen::Nodes)] else {
            self.status = "the Nodes screen has not loaded yet".into();
            return;
        };
        match sync_confirm(v) {
            Ok(c) => self.confirm = Some(c),
            Err(e) => self.status = e,
        }
    }

    /// The selected release on the Sites screen: (site, release, root).
    fn selected_release(&self) -> Option<(String, String, String)> {
        let Data::Ready(v) = &self.data[idx(Screen::Sites)] else {
            return None;
        };
        let all = rows(Screen::Sites, v);
        let row: Vec<String> = (*self.shown(&all.rows).get(self.selected)?).clone();
        // Rows hold sanitized names; map back to the API's own.
        let site = arr(&v["sites"]["sites"])
            .find(|x| x["name"].as_str().is_some_and(|n| sanitize(n) == row[0]))?;
        let release = arr(&site["releases"])
            .find(|r| r["id"].as_str().is_some_and(|id| sanitize(id) == row[1]))?;
        Some((
            site["name"].as_str()?.to_owned(),
            release["id"].as_str()?.to_owned(),
            release["root"].as_str().unwrap_or_default().to_owned(),
        ))
    }

    /// Opens the serve form for the selected release, prefilled with a
    /// route that serves another release of the same site.
    fn open_serve_form(&mut self) {
        if self.screen != Screen::Sites {
            self.status = "releases are served on the Sites screen".into();
            return;
        }
        let Data::Ready(v) = &self.data[idx(Screen::Sites)] else {
            self.status = "the Sites screen has not loaded yet".into();
            return;
        };
        if !v["config"]["document"].is_object() {
            self.status = match v["config"]["error"].as_str() {
                Some(e) => format!("the configuration cannot be read: {}", sanitize(e)),
                None => "no configuration is applied yet".into(),
            };
            return;
        }
        let Some((site, release, root)) = self.selected_release() else {
            self.status = "select a release first".into();
            return;
        };
        let route = arr(&v["sites"]["sites"])
            .filter(|x| x["name"] == site.as_str())
            .flat_map(|x| arr(&x["releases"]))
            .filter_map(|r| r["root"].as_str())
            .find_map(|root| routes_serving(v, root).next())
            .unwrap_or_default()
            .to_owned();
        self.form = Some(Form {
            title: format!("Serve {} release {}", sanitize(&site), sanitize(&release)),
            fields: vec![(SERVE_FIELDS[0], route)],
            at: 0,
            original: None,
            kind: FormKind::Serve {
                site,
                release,
                root,
            },
            base: v["config"]["version"].as_i64(),
            document: v["config"]["document"].clone(),
            choices: Vec::new(),
            folders: Vec::new(),
            secret: None,
            error: None,
            too_long: None,
            cursor: None,
        });
    }

    /// Opens the Inspector's question, prefilled with the last one.
    fn open_inspect_form(&mut self) {
        if self.screen != Screen::Inspector {
            self.go(Screen::Inspector);
        }
        let last = self.inspect_last.as_ref();
        let get = |k: &str, or: &str| last.and_then(|q| q[k].as_str()).unwrap_or(or).to_owned();
        self.form = Some(Form {
            title: "Which route does a request get?".into(),
            fields: INSPECT_FIELDS
                .iter()
                .copied()
                .zip([get("host", ""), get("path", "/"), get("method", "GET")])
                .collect(),
            at: 0,
            original: None,
            kind: FormKind::Inspect,
            base: None,
            document: Value::Null,
            choices: Vec::new(),
            folders: Vec::new(),
            secret: None,
            error: None,
            too_long: None,
            cursor: None,
        });
    }

    /// Sends a question to the Inspector; an answer to an older one is
    /// dropped.
    fn inspect(&mut self, req: Value) -> bool {
        let i = idx(Screen::Inspector);
        self.generation[i] += 1;
        self.inspect_last = Some(req.clone());
        let sent = self.send(Job::Inspect(req, self.generation[i]));
        self.in_flight[i] = sent;
        if sent {
            self.status = "asking the gateway…".into();
        }
        sent
    }

    fn renew_selected(&mut self) {
        if self.screen != Screen::Certificates {
            self.status = "certificates are renewed on the Certificates screen".into();
            return;
        }
        match self.selected_certificate() {
            Some((name, source)) if source == "acme" => {
                self.confirm = Some(Confirm {
                    changes: Vec::new(),
                    scroll: 0,
                    title: format!("Renew {} now?", sanitize(&name)),
                    lines: vec![
                        "The gateway asks its ACME CA for a new certificate now,".into(),
                        "even before the renewal date. CAs limit how often a name".into(),
                        "can be issued; use this after a fix, not routinely.".into(),
                    ],
                    pending: Pending::Renew { name },
                    base: None,
                });
            }
            Some(_) => {
                self.status =
                    "only ACME certificates renew; import new files for this one (i)".into();
            }
            None => self.status = "no certificate selected".into(),
        }
    }

    fn delete_selected_route(&mut self) {
        if self.screen != Screen::Routes {
            self.status = "routes are changed on the Routes screen".into();
            return;
        }
        let (Some((doc, base)), Some(id)) = (self.routes_document(), self.selected_route()) else {
            self.status = "no route selected".into();
            return;
        };
        match without_route(doc, &id) {
            Ok(new) => {
                let job = Job::PreviewChange {
                    title: format!("Delete route {}?", sanitize(&id)),
                    base,
                    old: doc.clone(),
                    new,
                    note: format!("terminal: delete route {id}"),
                };
                if self.send(job) {
                    self.status = "checking the change…".into();
                }
            }
            Err(e) => self.status = e,
        }
    }

    /// Builds the changed document from the form and asks for its
    /// validation and preview; the form stays open on a local error.
    /// Enter in a form. What was typed is never lost: a form the local
    /// checks refuse stays open with the reason inside it, and a form
    /// handed to the API is kept aside until the change is applied, so a
    /// refused preview or apply (an invalid value, a 409 because another
    /// client changed the configuration) brings it back as it was typed,
    /// with the API's answer in it.
    fn submit_form(&mut self) {
        let Some(before) = self.form.clone() else {
            return;
        };
        let (status, asked) = (self.status.clone(), self.asked.len());
        self.submit_form_inner();
        match &mut self.form {
            Some(f) if f.kind == before.kind && f.title == before.title => {
                if self.status != status && !self.status.is_empty() {
                    f.error = Some(self.status.clone());
                }
            }
            // Another form followed (a chained step): nothing to keep.
            Some(_) => {}
            // Kept with the job it became, or behind its confirmation; one
            // that changes nothing is done.
            None => {
                let mut kept = before;
                kept.error = None;
                let kept = Typed::Form(Box::new(kept));
                if self.asked.len() > asked {
                    if let Some(last) = self.asked.back_mut() {
                        last.typed = Some(kept);
                    }
                } else if self.confirm.is_some() {
                    self.parked = kept.into();
                }
            }
        }
    }

    /// Says why something was refused, and brings back what was typed: a
    /// form with the reason in it, the way to a text, or the order. What was
    /// opened meanwhile stays in front, and it comes back after that.
    fn refused(&mut self, typed: Option<Typed>, e: String) {
        if typed.is_some() && self.in_front() {
            self.status = format!("{e} · what you typed comes back when this is closed");
            self.held.push_back((Done::Refused(e), typed.into()));
            return;
        }
        match typed {
            Some(Typed::Form(mut f)) => {
                f.error = Some(e.clone());
                // What stands in the way is one question further down; not
                // asked yet when the certificates were on as the form opened.
                if e.contains("agree to Let's Encrypt's terms") {
                    let asked = |f: &Form| f.fields.iter().position(|(l, _)| *l == ACME_FIELDS[0]);
                    if asked(&f).is_none() {
                        f.ask_more(terms_questions());
                    }
                    if let Some(i) = asked(&f) {
                        f.focus(i);
                    }
                }
                self.form = Some(*f);
            }
            Some(Typed::Text(edit)) => self.edit_again(edit, &e),
            Some(Typed::Order(o)) => self.order = Some(o),
            None => {}
        }
        self.status = e;
    }

    fn submit_form_inner(&mut self) {
        let Some(f) = self.form.take() else { return };
        if self.submit_new_kinds(&f) {
            return;
        }
        if f.kind == FormKind::Inspect {
            match inspect_request(&f.fields) {
                Ok(r) => {
                    if !self.inspect(r) {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        if let FormKind::Serve {
            site,
            release,
            root,
        } = &f.kind
        {
            let route = f.fields[0].1.trim().to_owned();
            let built = if route.is_empty() {
                Err("name the route that serves the release".to_owned())
            } else {
                with_site_served(&f.document, &route, root)
            };
            match built {
                Ok((new, _)) if new == f.document => {
                    self.status = format!(
                        "route {} already serves {} {}",
                        sanitize(&route),
                        sanitize(site),
                        sanitize(release)
                    );
                }
                Ok((new, said)) => {
                    let job = Job::PreviewServe {
                        said,
                        title: format!(
                            "Serve {} {} on route {}?",
                            sanitize(site),
                            sanitize(release),
                            sanitize(&route)
                        ),
                        base: f.base,
                        old: f.document.clone(),
                        new,
                        note: format!("terminal: serve {site} release {release} on route {route}"),
                    };
                    if self.send(job) {
                        self.status = "checking the change…".into();
                    } else {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        if matches!(
            f.kind,
            FormKind::Purge | FormKind::SetApply | FormKind::SetDelete
        ) {
            let r = match f.kind {
                FormKind::Purge => purge_confirm(&f.fields).map(Ok),
                FormKind::SetDelete => set_delete_confirm(&f.fields).map(Ok),
                _ => set_plan_request(&f.fields).map(Err),
            };
            match r {
                Ok(Ok(c)) => self.confirm = Some(c),
                Ok(Err((name, routes))) => {
                    if self.send(Job::PlanSet { name, routes }) {
                        self.status = "planning the set…".into();
                    } else {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        if f.kind == FormKind::Import {
            match import_files(&f.fields) {
                Ok(r) => {
                    if self.send(Job::PlanImport(r)) {
                        self.status = "importing the certificate…".into();
                    } else {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        if let FormKind::App(route) = &f.kind {
            match app_request(route, &f.fields) {
                Ok(r) => {
                    if self.send(Job::PlanApp(r)) {
                        self.status = "planning the application…".into();
                    } else {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        if f.kind == FormKind::Domain {
            match domain_request(&f.fields) {
                Ok(r) => {
                    if self.send(Job::PlanDomain(r)) {
                        self.status = "planning the domain…".into();
                    } else {
                        self.form = Some(f);
                    }
                }
                Err(e) => {
                    self.status = e;
                    self.form = Some(f);
                }
            }
            return;
        }
        match with_route(&f.document, f.original.as_deref(), &f.fields) {
            Ok(new) => {
                let id = f.fields[0].1.trim().to_owned();
                let job = Job::PreviewChange {
                    title: match &f.original {
                        Some(o) => format!("Change route {}?", sanitize(o)),
                        None => format!("Add route {}?", sanitize(&id)),
                    },
                    base: f.base,
                    old: f.document.clone(),
                    new,
                    note: match &f.original {
                        Some(o) => format!("terminal: edit route {o}"),
                        None => format!("terminal: add route {id}"),
                    },
                };
                if self.send(job) {
                    self.status = "checking the change…".into();
                } else {
                    self.form = Some(f);
                }
            }
            Err(e) => {
                self.status = e;
                self.form = Some(f);
            }
        }
    }

    /// Submits the forms of the newer workflows; false for the others. On
    /// a local error (or a full queue) the form stays open with its values.
    fn submit_new_kinds(&mut self, f: &Form) -> bool {
        let mut follow = None;
        let r: Result<Option<Job>, String> = match &f.kind {
            FormKind::ContainerRoute(c) => build::container_domain_request(c, &f.fields).map(|r| {
                let domain = r["domain"].as_str().unwrap_or_default().to_owned();
                follow = Some(Follow::AppForDomain(domain));
                Some(Job::PlanDomain(r))
            }),
            FormKind::Labels => build::labels_request(&f.fields).map(|r| Some(Job::Labels(r))),
            FormKind::Upstream => {
                build::with_upstream(&f.document, f.original.as_deref(), &f.fields).map(|new| {
                    let id = f.fields[0].1.trim().to_owned();
                    Some(Job::PreviewChange {
                        title: match &f.original {
                            Some(o) => format!("Change upstream {}?", sanitize(o)),
                            None => format!("Add upstream {}?", sanitize(&id)),
                        },
                        base: f.base,
                        old: f.document.clone(),
                        new,
                        note: match &f.original {
                            Some(o) => format!("terminal: edit upstream {o}"),
                            None => format!("terminal: add upstream {id}"),
                        },
                    })
                })
            }
            FormKind::Rollout(upstream) => {
                build::rollout_request(upstream, &f.fields).map(|(body, step)| {
                    let percent = body["percent"].as_u64().unwrap_or(0);
                    Some(Job::Plan {
                        path: "/api/v1/rollouts/plan".into(),
                        title: format!("Canary {step} on {} ({percent}%)?", sanitize(upstream)),
                        note: format!("terminal: rollout {step} on {upstream} ({percent}%)"),
                        body,
                    })
                })
            }
            FormKind::MiddlewarePick(route) => {
                let pick = MwKind::parse(&f.fields[0].1)
                    .and_then(|k| Ok((k, build::yes_no_answer(&f.fields[1].1)?)));
                match pick {
                    Ok((kind, true)) => {
                        build::without_middleware(&f.document, route, kind).map(|new| {
                            follow = Some(Follow::Order(route.clone()));
                            Some(Job::PreviewChange {
                                title: format!(
                                    "Remove {} from route {}?",
                                    kind.name(),
                                    sanitize(route)
                                ),
                                base: f.base,
                                old: f.document.clone(),
                                new,
                                note: format!(
                                    "terminal: remove {} from route {route}",
                                    kind.name()
                                ),
                            })
                        })
                    }
                    Ok((MwKind::Compress, false)) => {
                        build::with_middleware(&f.document, route, MwKind::Compress, &[], None).map(
                            |new| {
                                follow = Some(Follow::Order(route.clone()));
                                Some(Job::PreviewChange {
                                    title: format!("Compress route {}?", sanitize(route)),
                                    base: f.base,
                                    old: f.document.clone(),
                                    new,
                                    note: format!("terminal: compress on route {route}"),
                                })
                            },
                        )
                    }
                    Ok((kind, false)) => {
                        build::middleware_values(&f.document, route, kind).map(|values| {
                            let mut next = Form::new(
                                format!("{} on route {}", kind.name(), sanitize(route)),
                                kind.fields().iter().copied().zip(values).collect(),
                                FormKind::Middleware {
                                    route: route.clone(),
                                    kind,
                                },
                                f.base,
                                f.document.clone(),
                            )
                            .choices(kind.choices());
                            if kind == MwKind::BasicAuth {
                                next.secret = Some((1, Secret::default()));
                            }
                            self.form = Some(next);
                            None
                        })
                    }
                    Err(e) => Err(e),
                }
            }
            FormKind::Middleware { route, kind } if *kind == MwKind::BasicAuth => {
                let password = f
                    .secret
                    .as_ref()
                    .map(|(_, p)| p.clone())
                    .unwrap_or_default();
                let n = password.0.chars().count();
                if !(8..=72).contains(&n) || password.0.len() > 72 {
                    Err("the password needs 8 to 72 characters".into())
                } else if f.fields[0].1.trim().is_empty() {
                    Err("give the username".into())
                } else {
                    follow = Some(Follow::Order(route.clone()));
                    Ok(Some(Job::BasicAuth {
                        route: route.clone(),
                        fields: f.fields.clone(),
                        password,
                        base: f.base,
                        old: f.document.clone(),
                    }))
                }
            }
            FormKind::Middleware { route, kind } => {
                build::with_middleware(&f.document, route, *kind, &f.fields, None).map(|new| {
                    if new == f.document {
                        return None;
                    }
                    follow = Some(Follow::Order(route.clone()));
                    Some(Job::PreviewChange {
                        title: format!("Set {} on route {}?", kind.name(), sanitize(route)),
                        base: f.base,
                        old: f.document.clone(),
                        new,
                        note: format!("terminal: {} on route {route}", kind.name()),
                    })
                })
            }
            FormKind::Export => build::absolute(&f.fields[0].1, "the export file")
                .map(|p| Some(Job::Config(Then::Export(p)))),
            FormKind::ImportConfig => build::absolute(&f.fields[0].1, "the configuration file")
                .map(|p| Some(Job::Config(Then::Import(p)))),
            FormKind::Migrate => build::migrate_input(&f.fields).map(|m| Some(Job::Migrate(m))),
            FormKind::SiteCreate => {
                let name = f.fields[0].1.trim().to_owned();
                if name.is_empty() {
                    Err("give the site a name".into())
                } else {
                    Ok(Some(Job::Call {
                        method: Method::POST,
                        path: "/api/v1/sites".into(),
                        body: Some(json!({"name": name})),
                        done: format!("site {} created; u uploads a release", sanitize(&name)),
                    }))
                }
            }
            FormKind::Upload => {
                let site = f.fields[0].1.trim().to_owned();
                let path = std::path::PathBuf::from(f.fields[1].1.trim());
                if site.is_empty() {
                    Err("name the site the release is for".into())
                } else {
                    build::archive_check(&path).map(|size| {
                        self.confirm = Some(Confirm {
                            changes: Vec::new(),
                            scroll: 0,
                            title: format!(
                                "Upload {} to site {}?",
                                sanitize(&path.display().to_string()),
                                sanitize(&site)
                            ),
                            lines: vec![
                                format!(
                                    "{} ({} bytes) becomes a new release; nothing is served yet.",
                                    build::size_text(size),
                                    size
                                ),
                                "The panel unpacks it confined to the sites folder and refuses"
                                    .into(),
                                "links, devices and names that leave it. s serves it afterwards."
                                    .into(),
                            ],
                            pending: Pending::Upload { site, path },
                            base: None,
                        });
                        None
                    })
                }
            }
            FormKind::Invite => build::invite_request(&f.fields).map(|body| {
                Some(Job::Invite {
                    body,
                    panel: self.target.clone(),
                })
            }),
            _ => return false,
        };
        match r {
            Ok(Some(job)) => {
                if self.send(job) {
                    if let Some(last) = self.asked.back_mut() {
                        last.follow = follow;
                    }
                    self.status = "asking the API…".into();
                } else {
                    self.form = Some(f.clone());
                }
            }
            Ok(None) => {
                if self.form.is_none() && self.confirm.is_none() {
                    self.status = "no change".into();
                }
            }
            Err(e) => {
                let mut f = f.clone();
                f.error = Some(e.clone());
                self.status = e;
                self.form = Some(f);
            }
        }
        true
    }

    /// Keys while the form is open.
    fn form_key(&mut self, k: KeyEvent) {
        use input::Edit;
        let Some(f) = &mut self.form else { return };
        f.too_long = None;
        let n = f.fields.len().max(1);
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        let has_choices = f.choices.get(f.at).is_some_and(|c| !c.is_empty());
        let yes_no = f
            .choices
            .get(f.at)
            .is_some_and(|c| c.len() == 2 && c.iter().all(|x| x == "yes" || x == "no"));
        let edit = match k.code {
            KeyCode::Left if ctrl || alt => Some(Edit::WordLeft),
            KeyCode::Right if ctrl || alt => Some(Edit::WordRight),
            KeyCode::Left if !has_choices => Some(Edit::Left),
            KeyCode::Right if !has_choices => Some(Edit::Right),
            KeyCode::Home => Some(Edit::Home),
            KeyCode::End => Some(Edit::End),
            KeyCode::Char('a') if ctrl => Some(Edit::Home),
            KeyCode::Char('e') if ctrl => Some(Edit::End),
            KeyCode::Char('b') if alt => Some(Edit::WordLeft),
            KeyCode::Char('f') if alt => Some(Edit::WordRight),
            KeyCode::Backspace if ctrl || alt => Some(Edit::CutWord),
            KeyCode::Char('w') if ctrl => Some(Edit::CutWord),
            KeyCode::Char('u') if ctrl => Some(Edit::CutToStart),
            KeyCode::Char('k') if ctrl => Some(Edit::CutToEnd),
            KeyCode::Backspace => Some(Edit::Backspace),
            KeyCode::Delete => Some(Edit::Delete),
            _ => None,
        };
        if let Some(e) = edit {
            f.edit(e);
            return;
        }
        match k.code {
            KeyCode::Esc => {
                self.form = None;
                self.status = "cancelled".into();
            }
            KeyCode::Enter => self.submit_form(),
            KeyCode::Char('o') if ctrl => self.open_picker(),
            KeyCode::Tab | KeyCode::Down => f.focus((f.at + 1) % n),
            KeyCode::BackTab | KeyCode::Up => f.focus((f.at + n - 1) % n),
            KeyCode::Right => f.cycle(1),
            KeyCode::Left => f.cycle(-1),
            // Space flips a yes/no field; elsewhere it is a space.
            KeyCode::Char(' ') if yes_no => f.cycle(1),
            KeyCode::Char(ch) if !ch.is_control() && !ctrl && !alt => {
                let mut b = [0u8; 4];
                f.type_text(ch.encode_utf8(&mut b));
            }
            _ => {}
        }
    }

    /// Opens the middleware order editor for the selected route.
    fn open_order(&mut self) {
        if self.screen != Screen::Routes {
            self.status = "routes are changed on the Routes screen".into();
            return;
        }
        let (Some((doc, base)), Some(id)) = (self.routes_document(), self.selected_route()) else {
            self.status = "no route selected".into();
            return;
        };
        match order_rows(doc, &id) {
            Ok(rows) if rows.is_empty() => self.status = "this route has no middleware".into(),
            Ok(rows) => {
                self.order = Some(OrderEditor {
                    route: id,
                    rows,
                    at: 0,
                    scroll: None,
                    base,
                    document: doc.clone(),
                });
            }
            Err(e) => self.status = e,
        }
    }

    /// Moves what the order editor shows, which may be longer than its
    /// window: the arrows select a middleware there.
    fn scroll_order(&mut self, code: KeyCode) {
        let Some(o) = &mut self.order else { return };
        let h = self.hits.get_mut();
        o.scroll = scrolled(code, o.scroll.unwrap_or(h.order_first), h.text_max);
    }

    fn order_key(&mut self, k: KeyEvent) {
        if matches!(k.code, KeyCode::PageUp | KeyCode::PageDown) {
            return self.scroll_order(k.code);
        }
        let Some(o) = &mut self.order else { return };
        o.scroll = None;
        let n = o.rows.len();
        let shift = k.modifiers.contains(KeyModifiers::SHIFT);
        match k.code {
            KeyCode::Esc => {
                self.order = None;
                self.status = "cancelled".into();
            }
            KeyCode::Up if shift => o.at = move_row(&mut o.rows, o.at, -1),
            KeyCode::Down if shift => o.at = move_row(&mut o.rows, o.at, 1),
            KeyCode::Char('K') => o.at = move_row(&mut o.rows, o.at, -1),
            KeyCode::Char('J') => o.at = move_row(&mut o.rows, o.at, 1),
            KeyCode::Up | KeyCode::Char('k') => o.at = o.at.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => o.at = (o.at + 1).min(n.saturating_sub(1)),
            KeyCode::Char(' ') => {
                if let Some(r) = o.rows.get_mut(o.at) {
                    r.on = !r.on;
                }
            }
            KeyCode::Enter => {
                let (id, base) = (o.route.clone(), o.base);
                match with_order_rows(&o.document, &id, &o.rows) {
                    Ok(new) => {
                        let job = Job::PreviewChange {
                            title: format!("Change the middleware order of {}?", sanitize(&id)),
                            base,
                            old: o.document.clone(),
                            new,
                            note: format!("terminal: middleware order of route {id}"),
                        };
                        let typed = self.order.take().map(Typed::Order);
                        if self.send_for(typed, job) {
                            self.status = "checking the change…".into();
                        }
                    }
                    Err(e) => self.status = e,
                }
            }
            _ => {}
        }
    }

    fn rollback_selected(&mut self) {
        if self.screen != Screen::History {
            self.status = "rollback works on the History screen".into();
            return;
        }
        let Some(r) = self.rows() else { return };
        let vis = self.shown(&r.rows);
        let Some(row) = vis.get(self.selected) else {
            return;
        };
        match row[1].parse::<i64>() {
            Ok(v) => {
                if self.send(Job::PreviewRollback(v)) {
                    self.status = format!("preparing the rollback preview for version {v}…");
                }
            }
            Err(_) => self.status = "no version selected".into(),
        }
    }

    /// Undo from any screen: a preview of rolling back to the version
    /// applied before the running one, applied only after a yes.
    fn undo(&mut self) {
        if self.send(Job::PreviewUndo) {
            self.status = "preparing the undo preview…".into();
        }
    }

    /// Handles a key; true means quit.
    pub fn key(&mut self, k: KeyEvent) -> bool {
        if k.kind != KeyEventKind::Press {
            return false;
        }
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return true;
        }
        // Nothing is typed, chosen or applied that nobody sees.
        if self.hits.borrow().too_small {
            return k.code == KeyCode::Char('q');
        }
        self.waiting = None;
        if self.help {
            // The scroll keys move a list taller than the terminal; any
            // other key closes the overlay and does nothing else.
            let max = self.hits.borrow().help_max;
            let at = &mut self.help_scroll;
            match k.code {
                KeyCode::Down | KeyCode::Char('j') => *at = (*at + 1).min(max),
                KeyCode::Up | KeyCode::Char('k') => *at = at.saturating_sub(1),
                KeyCode::PageDown | KeyCode::Char(' ') => *at = (*at + PAGE).min(max),
                KeyCode::PageUp => *at = at.saturating_sub(PAGE),
                KeyCode::Home | KeyCode::Char('g') => *at = 0,
                KeyCode::End | KeyCode::Char('G') => *at = max,
                _ => self.help = false,
            }
            return false;
        }
        // Pressed twice, or held down, an answer is one: it is not meant for
        // a question that came up after it, nor is its letter for a form
        // that a refusal brought back.
        if let Some((code, at)) = self.answered.take()
            && code == k.code
            && at.elapsed() < WORD
            && (self.confirm.is_some() || (self.form.is_some() && matches!(code, KeyCode::Char(_))))
        {
            // (Esc is pressed until something happens: for that moment only.)
            let esc = code == KeyCode::Esc;
            self.answered = Some((code, if esc { at } else { Instant::now() }));
            return false;
        }
        let text_max = self.hits.borrow().text_max;
        if let Some(c) = &mut self.confirm {
            // Arrows scroll a long preview; they do not cancel it.
            if let Some(to) = scrolled(k.code, c.scroll, text_max) {
                c.scroll = to;
                return false;
            }
            let typing = self.stray.is_some_and(|t| t.elapsed() < WORD);
            match k.code {
                // The buttons: Cancel has the focus when the dialog opens.
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                    self.confirm_apply = !self.confirm_apply;
                    if typing {
                        self.stray = Some(Instant::now());
                    }
                    return false;
                }
                // A word typed for something else as the dialog came up
                // answers nothing, whatever its letters are, nor does the
                // Enter behind it.
                KeyCode::Char(_) | KeyCode::Enter if typing => {
                    self.stray = Some(Instant::now());
                    return false;
                }
                KeyCode::Char('y' | 'Y' | 'n' | 'N') | KeyCode::Esc | KeyCode::Enter => {}
                // Anything else is not an answer: the dialog stays.
                KeyCode::Char(_) => {
                    self.stray = Some(Instant::now());
                    return false;
                }
                _ => return false,
            }
        }
        if let Some(c) = self.confirm.take() {
            let apply = matches!(k.code, KeyCode::Char('y' | 'Y'))
                || (k.code == KeyCode::Enter && self.confirm_apply);
            self.confirm_apply = false;
            self.stray = None;
            self.answered = Some((k.code, Instant::now()));
            let mut asked = std::mem::take(&mut self.parked);
            if apply {
                let job = match c.pending {
                    Pending::Rollback { version } => {
                        self.status = format!("rolling back to version {version}…");
                        Job::Rollback {
                            version,
                            base: c.base,
                        }
                    }
                    Pending::Apply { document, note } => {
                        self.status = "applying…".into();
                        if let Some(Follow::AppForDomain(d)) = &asked.follow {
                            asked.follow = build::forward_route_for(&document, d).map(Follow::App);
                        }
                        Job::Apply {
                            document,
                            base: c.base,
                            note,
                        }
                    }
                    Pending::Renew { name } => {
                        self.status = format!("asking for a new {} certificate…", sanitize(&name));
                        Job::Renew(name)
                    }
                    Pending::SyncNodes => {
                        self.status = "syncing the nodes…".into();
                        Job::SyncNodes
                    }
                    Pending::Call {
                        method,
                        path,
                        body,
                        doing,
                        done,
                    } => {
                        self.status = doing;
                        Job::Call {
                            method,
                            path,
                            body,
                            done,
                        }
                    }
                    Pending::Upload { site, path } => {
                        self.status = "uploading…".into();
                        Job::Upload { site, path }
                    }
                    Pending::Edit(edit) => {
                        let job = Job::Config(Then::Editor(edit.scope.clone()));
                        if self.send_for(Typed::Text(edit), job) {
                            self.status = "reading the configuration…".into();
                        }
                        return false;
                    }
                };
                self.send_for(asked, job);
            } else {
                // Cancel on a preview opened from a form goes back to that
                // form, as it was typed, to change it (Esc there closes
                // it), and so it does to a text or an order; n drops the
                // change.
                let drops = matches!(k.code, KeyCode::Char(_));
                match asked.typed.filter(|_| !drops) {
                    Some(Typed::Form(f)) => {
                        self.form = Some(*f);
                        self.status = "not applied; back to the form (Esc closes it)".into();
                    }
                    Some(typed) => self.refused(Some(typed), "not applied".into()),
                    None => self.status = "cancelled".into(),
                }
            }
            return false;
        }
        if let Some(v) = &mut self.viewer {
            if let Some(to) = scrolled(k.code, v.scroll, text_max) {
                v.scroll = to;
                return false;
            }
            // Any other key closes it; its lines are wiped on drop. The
            // label builder's form comes back, to change and build again;
            // Esc there closes it.
            self.viewer = None;
            if let Some(Typed::Form(f)) = std::mem::take(&mut self.parked).typed {
                self.form = Some(*f);
                self.status =
                    "labels closed; change the form and Enter builds again, Esc closes".into();
            }
            return false;
        }
        if let Some(p) = &mut self.picker {
            let a = p.key(k);
            self.picker_action(a);
            return false;
        }
        if self.form.is_some() {
            self.form_key(k);
            return false;
        }
        if self.order.is_some() {
            self.order_key(k);
            return false;
        }
        if let Some((items, sel)) = &mut self.menu {
            let n = items.len();
            match k.code {
                KeyCode::Esc | KeyCode::Char('.') => self.menu = None,
                KeyCode::Up | KeyCode::Char('k') => *sel = sel.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *sel = (*sel + 1).min(n.saturating_sub(1)),
                KeyCode::Enter => {
                    let key = items.get(*sel).and_then(|(k, _, _)| menu_key(k));
                    self.menu = None;
                    if let Some(code) = key {
                        return self.key(KeyEvent::new(code, KeyModifiers::NONE));
                    }
                }
                // The key itself runs the entry, as on the screen.
                _ => {
                    self.menu = None;
                    return self.key(k);
                }
            }
            return false;
        }
        if let Some((q, sel)) = &mut self.palette {
            let cmds = palette_matches(q, self.perms.as_deref());
            match k.code {
                KeyCode::Esc => self.palette = None,
                KeyCode::Up => *sel = sel.saturating_sub(1),
                KeyCode::Down | KeyCode::Tab => {
                    *sel = (*sel + 1).min(cmds.len().saturating_sub(1));
                }
                KeyCode::BackTab => *sel = sel.saturating_sub(1),
                KeyCode::PageUp => *sel = sel.saturating_sub(PAGE),
                KeyCode::PageDown => *sel = (*sel + PAGE).min(cmds.len().saturating_sub(1)),
                KeyCode::Char('n') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    *sel = (*sel + 1).min(cmds.len().saturating_sub(1));
                }
                KeyCode::Char('p') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    *sel = sel.saturating_sub(1);
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    q.clear();
                    *sel = 0;
                }
                KeyCode::Backspace => {
                    q.pop();
                    *sel = 0;
                }
                KeyCode::Char(ch)
                    if !k.modifiers.contains(KeyModifiers::CONTROL)
                        && !ch.is_control()
                        && q.chars().count() < MAX_SEARCH =>
                {
                    q.push(ch);
                    *sel = 0;
                }
                KeyCode::Enter => match cmds.get(*sel) {
                    // Kept open: the operator sees why and picks another.
                    Some((n, _, Some(lack))) => {
                        self.status = format!(
                            "{n}: this credential lacks the {lack} permission (ask an owner or use another token)"
                        );
                    }
                    Some((_, c, None)) => {
                        let c = c.clone();
                        self.palette = None;
                        return self.run(c);
                    }
                    None => self.palette = None,
                },
                _ => {}
            }
            return false;
        }
        if self.filtering {
            match k.code {
                KeyCode::Esc => {
                    self.filtering = false;
                    self.filter.clear();
                }
                KeyCode::Enter => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(ch) if self.filter.chars().count() < MAX_SEARCH => {
                    self.filter.push(ch);
                }
                _ => {}
            }
            self.selected = 0;
            return false;
        }
        let i = idx(self.screen);
        if self.nav_focus {
            let n = Screen::ALL.len();
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.go(Screen::ALL[(i + n - 1) % n]);
                    return false;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.go(Screen::ALL[(i + 1) % n]);
                    return false;
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.go(Screen::ALL[0]);
                    return false;
                }
                KeyCode::End | KeyCode::Char('G') => {
                    self.go(Screen::ALL[n - 1]);
                    return false;
                }
                KeyCode::Enter
                | KeyCode::Right
                | KeyCode::Char('l')
                | KeyCode::Esc
                | KeyCode::Tab
                | KeyCode::BackTab => {
                    self.nav_focus = false;
                    return false;
                }
                _ => {}
            }
        }
        match k.code {
            KeyCode::Tab | KeyCode::BackTab => {
                self.nav_focus = true;
                return false;
            }
            KeyCode::Char('q') => return true,
            KeyCode::Char('?') | KeyCode::F(1) => {
                self.help = true;
                self.help_scroll = 0;
            }
            KeyCode::Char('>') => self.resort(1),
            KeyCode::Char('<') => self.resort(-1),
            KeyCode::Char('S') => self.resort(0),
            KeyCode::Char('M') => {
                self.mouse = !self.mouse;
                self.status = if self.mouse {
                    "mouse on: click a screen or a row, the wheel scrolls".into()
                } else {
                    "mouse off: the terminal selects text again; M turns it back on".into()
                };
            }
            // Enter acts on the selected row where a screen has an obvious
            // action (the first of its keys in the help).
            KeyCode::Enter if self.screen == Screen::Routes => self.open_route_form(true),
            KeyCode::Enter if self.screen == Screen::Upstreams => {
                self.upstream_then(true, Then::UpstreamForm);
            }
            KeyCode::Enter if self.screen == Screen::Diagnostics => self.fix_selected_finding(),
            KeyCode::Enter if self.screen == Screen::Containers => self.open_container_route(),
            KeyCode::Enter if self.screen == Screen::Sites => self.open_serve_form(),
            // Elsewhere Enter opens the selected row whole, as text to read
            // and copy (an audit entry, a version, a certificate).
            KeyCode::Enter
                if !matches!(
                    self.screen,
                    Screen::Inspector | Screen::Overview | Screen::Topology
                ) =>
            {
                self.show_row();
            }
            KeyCode::PageDown => {
                self.selected = (self.selected + PAGE).min(self.visible_len().saturating_sub(1));
            }
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(PAGE),
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => {
                self.selected = self.visible_len().saturating_sub(1);
            }
            KeyCode::Char(':') | KeyCode::Char('p') | KeyCode::Char('k')
                if k.code == KeyCode::Char(':') || k.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                self.palette = Some((String::new(), 0));
            }
            KeyCode::Char('/') => self.filtering = true,
            KeyCode::Char('.') => self.open_menu(),
            KeyCode::Char(' ') => {
                self.paused = !self.paused;
                self.status = if self.paused {
                    "paused: this screen is not refreshed; Space resumes".into()
                } else {
                    self.invalidate(self.screen);
                    "resumed".into()
                };
            }
            KeyCode::Char('r') if self.screen == Screen::Inspector => {
                match self.inspect_last.clone() {
                    Some(q) => {
                        self.inspect(q);
                    }
                    None => self.open_inspect_form(),
                }
            }
            KeyCode::Char('r') => self.invalidate(self.screen),
            KeyCode::Char('R') => self.rollback_selected(),
            KeyCode::Char('Z') => self.undo(),
            KeyCode::Char('n') if self.screen == Screen::Routes => self.open_route_form(false),
            KeyCode::Char('a') if self.screen == Screen::Routes => self.open_domain_form(),
            KeyCode::Char('a') if self.screen == Screen::Overview => {
                return self.run(Command::AddDomain);
            }
            KeyCode::Char('p') if self.screen == Screen::Routes => self.open_app_form(),
            KeyCode::Char('e') if self.screen == Screen::Routes => self.open_route_form(true),
            KeyCode::Char('o') if self.screen == Screen::Routes => self.open_order(),
            KeyCode::Char('d') if self.screen == Screen::Routes => self.delete_selected_route(),
            KeyCode::Char('i') if self.screen == Screen::Certificates => self.open_import_form(),
            KeyCode::Char('n') if self.screen == Screen::Certificates => self.renew_selected(),
            KeyCode::Char('p') if self.screen == Screen::Cache => self.open_purge_form(),
            KeyCode::Char('a') if self.screen == Screen::Middleware => self.open_set_form(false),
            KeyCode::Char('x') if self.screen == Screen::Middleware => self.open_set_form(true),
            KeyCode::Char('f') if self.screen == Screen::Diagnostics => self.fix_selected_finding(),
            KeyCode::Char('s') if self.screen == Screen::Nodes => self.sync_nodes(),
            KeyCode::Char('s') if self.screen == Screen::Sites => self.open_serve_form(),
            KeyCode::Char('i') | KeyCode::Enter if self.screen == Screen::Inspector => {
                self.open_inspect_form();
            }
            KeyCode::Char('m') if matches!(self.screen, Screen::Routes | Screen::Middleware) => {
                self.open_middleware_pick();
            }
            KeyCode::Char('E') => self.edit_selected(),
            KeyCode::Char('n') if self.screen == Screen::Upstreams => {
                self.upstream_then(false, |_| Then::UpstreamForm(None));
            }
            KeyCode::Char('e') if self.screen == Screen::Upstreams => {
                self.upstream_then(true, Then::UpstreamForm);
            }
            KeyCode::Char('d') if self.screen == Screen::Upstreams => {
                self.upstream_then(true, |id| Then::UpstreamDelete(id.unwrap_or_default()));
            }
            KeyCode::Char('c') if self.screen == Screen::Upstreams => self.open_rollout_form(),
            KeyCode::Char('a') if self.screen == Screen::Containers => {
                self.open_container_route();
            }
            KeyCode::Char('l') if self.screen == Screen::Containers => self.open_labels(),
            KeyCode::Char('c') if self.screen == Screen::Sites => self.open_site_create(),
            KeyCode::Char('u') if self.screen == Screen::Sites => self.open_upload_form(),
            KeyCode::Char('x') if self.screen == Screen::Sites => self.delete_selected_release(),
            KeyCode::Char('i') if self.screen == Screen::Nodes => self.open_invite_form(),
            KeyCode::Char('x') if self.screen == Screen::Nodes => self.remove_selected_node(),
            KeyCode::Right => self.go(Screen::ALL[(i + 1) % Screen::ALL.len()]),
            KeyCode::Left => {
                self.go(Screen::ALL[(i + Screen::ALL.len() - 1) % Screen::ALL.len()]);
            }
            KeyCode::Char(d @ '0'..='9') => {
                // 1–9 are the first nine screens, 0 the tenth.
                let n = (d as usize - '0' as usize + 9) % 10;
                if let Some(s) = Screen::ALL.get(n) {
                    self.go(*s);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.visible_len().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Esc => self.filter.clear(),
            _ => {}
        }
        false
    }

    /// Pasted text. It is text and nothing else: where something is being
    /// typed (a form's field, the command palette, the filter) its
    /// characters are added there, and everywhere else it is dropped, so
    /// what a paste holds never acts as the keys of a screen (`d`, `y`,
    /// `q`). Line breaks and other control characters are left out, so a
    /// paste neither confirms nor moves on. A field takes all of it or, over
    /// its limit, nothing (see [`Form::type_text`]).
    pub fn paste(&mut self, text: &str) {
        // In the order `key` looks: what lies over a text input gets the
        // keys, and none of those takes text.
        let above_form =
            self.help || self.confirm.is_some() || self.viewer.is_some() || self.picker.is_some();
        let typing = !above_form
            && !self.hits.borrow().too_small
            && (self.form.is_some()
                || (self.order.is_none() && (self.palette.is_some() || self.filtering)));
        if !typing {
            return;
        }
        if let Some(f) = &mut self.form {
            self.waiting = None;
            f.type_text(text);
            return;
        }
        for ch in text.chars().filter(|c| !c.is_control()).take(MAX_SEARCH) {
            self.key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
    }

    /// The selected row in the viewer: every column on a line of its own,
    /// sanitized, the mouse off so it can be selected and copied.
    fn show_row(&mut self) {
        let Some(r) = self.rows() else { return };
        let vis = self.shown(&r.rows);
        let Some(cells) = vis.get(self.selected) else {
            self.status = "no row selected".into();
            return;
        };
        let w = r
            .head
            .iter()
            .map(|h| h.chars().count())
            .max()
            .unwrap_or(0)
            .max(5);
        let lines = r
            .head
            .iter()
            .zip(cells.iter())
            .map(|(h, c)| {
                let h = if h.is_empty() { "STATE" } else { h };
                format!(" {h:<w$}  {}", sanitize_all(c))
            })
            .collect();
        self.viewer = Some(Viewer {
            title: format!(
                "{} · row {} of {}",
                self.screen.title(),
                self.selected + 1,
                vis.len()
            ),
            lines,
            scroll: 0,
        });
    }

    /// Opens the actions menu: the keys of the screen in front.
    fn open_menu(&mut self) {
        let items: Vec<keys::Key> = keys::on(self.screen).to_vec();
        if items.is_empty() {
            self.status = format!(
                "{} has no actions of its own; : lists every command",
                self.screen.title()
            );
            return;
        }
        self.menu = Some((items, 0));
    }

    /// The dialog in front, in the order [`App::key`] gives them keys.
    fn layer(&self) -> Layer {
        if self.help {
            Layer::Help
        } else if self.confirm.is_some() {
            Layer::Confirm
        } else if self.viewer.is_some() {
            Layer::Viewer
        } else if self.picker.is_some() {
            Layer::Picker
        } else if self.form.is_some() {
            Layer::Form
        } else if self.order.is_some() {
            Layer::Order
        } else if self.menu.is_some() {
            Layer::Menu
        } else if self.palette.is_some() {
            Layer::Palette
        } else {
            Layer::Screen
        }
    }

    /// Whether something in front of the screen takes the keys: a dialog,
    /// the filter, or `$EDITOR`, which opens before the next frame.
    fn in_front(&self) -> bool {
        self.layer() != Layer::Screen || self.filtering || self.edit.is_some()
    }

    /// The mouse in a dialog: only the dialog in front gets it; a click
    /// outside it does nothing.
    fn dialog_mouse(&mut self, layer: Layer, m: MouseEvent) -> bool {
        let (modal, hit) = {
            let h = self.hits.borrow();
            let hit = h
                .clicks
                .iter()
                .find(|(r, _)| inside(*r, m.column, m.row))
                .map(|(r, c)| (*r, *c));
            (h.modal, hit)
        };
        let wheel = match m.kind {
            MouseEventKind::ScrollDown => Some(true),
            MouseEventKind::ScrollUp => Some(false),
            _ => None,
        };
        if let Some(down) = wheel {
            let code = if down { KeyCode::Down } else { KeyCode::Up };
            match layer {
                Layer::Help | Layer::Confirm | Layer::Viewer => {
                    for _ in 0..WHEEL {
                        self.key(KeyEvent::new(code, KeyModifiers::NONE));
                    }
                }
                Layer::Order => {
                    for _ in 0..WHEEL {
                        self.scroll_order(code);
                    }
                }
                // One field, entry or row per notch.
                _ => {
                    self.key(KeyEvent::new(code, KeyModifiers::NONE));
                }
            }
            return false;
        }
        if !matches!(m.kind, MouseEventKind::Down(MouseButton::Left)) {
            return false;
        }
        if layer == Layer::Help {
            self.help = false;
            return false;
        }
        if !modal.is_some_and(|r| inside(r, m.column, m.row)) {
            return false;
        }
        match hit {
            Some((_, Click::Key(code))) => {
                // A button that was clicked is meant, whatever was typed.
                self.stray = None;
                return self.key(KeyEvent::new(code, KeyModifiers::NONE));
            }
            Some((_, Click::Cycle { field, by })) => {
                if let Some(f) = &mut self.form {
                    f.focus(field);
                    f.cycle(by);
                }
            }
            Some((r, Click::Field { field, x, cols })) => {
                if let Some(f) = &mut self.form {
                    // A click on the value of a choice field in focus picks
                    // the next choice.
                    let on_value = m.row + 1 == r.bottom();
                    if f.at == field
                        && on_value
                        && f.choices.get(field).is_some_and(|c| !c.is_empty())
                    {
                        f.cycle(1);
                        return false;
                    }
                    if f.at != field {
                        f.focus(field);
                    }
                    // A click on the value line puts the cursor there.
                    if on_value && m.column >= x {
                        let masked = f.masked();
                        let text = if masked {
                            f.secret
                                .as_ref()
                                .map(|(_, p)| p.0.as_str().to_owned())
                                .unwrap_or_default()
                        } else {
                            f.fields.get(field).map(|x| x.1.clone()).unwrap_or_default()
                        };
                        let at = f.cursor_at();
                        f.cursor = Some(input::at_column(
                            &text,
                            at,
                            usize::from(cols),
                            usize::from(m.column - x),
                        ));
                    }
                }
            }
            Some((_, Click::Item(i))) => {
                let again = match layer {
                    Layer::Palette => self
                        .palette
                        .as_mut()
                        .map(|(_, sel)| std::mem::replace(sel, i) == i),
                    Layer::Menu => self
                        .menu
                        .as_mut()
                        .map(|(_, sel)| std::mem::replace(sel, i) == i),
                    Layer::Picker => self
                        .picker
                        .as_mut()
                        .map(|p| std::mem::replace(&mut p.at, i) == i),
                    Layer::Order => self
                        .order
                        .as_mut()
                        .map(|o| std::mem::replace(&mut o.at, i) == i),
                    _ => None,
                };
                // A second click on the selected entry opens it (the order
                // editor turns it on or off).
                if again == Some(true) {
                    let code = if layer == Layer::Order {
                        KeyCode::Char(' ')
                    } else {
                        KeyCode::Enter
                    };
                    return self.key(KeyEvent::new(code, KeyModifiers::NONE));
                }
            }
            None => {}
        }
        false
    }

    /// Whether the terminal should report the mouse now: not while text is
    /// shown to be copied (an invite code, labels) or when turned off.
    pub fn wants_mouse(&self) -> bool {
        self.mouse && self.viewer.is_none()
    }

    /// A click picks a screen in the sidebar or a row; a click on the
    /// selected row acts like `Enter`, a right click opens the row's
    /// actions. The wheel moves the selection. In a dialog the mouse goes
    /// to the dialog alone ([`App::dialog_mouse`]).
    pub fn mouse_event(&mut self, m: MouseEvent) -> bool {
        if self.hits.borrow().too_small {
            return false;
        }
        if !matches!(m.kind, MouseEventKind::Moved) {
            self.waiting = None;
        }
        let layer = self.layer();
        if m.kind == MouseEventKind::Down(MouseButton::Left) {
            // The second half of a double click belongs to what was in front
            // at its first half, not to a question that came up under the
            // pointer.
            let other = |(l, at): (Layer, Instant)| l != layer && at.elapsed() < WORD;
            if layer == Layer::Confirm && self.clicked.is_some_and(other) {
                return false;
            }
            self.clicked = Some((layer, Instant::now()));
        }
        if layer != Layer::Screen {
            return self.dialog_mouse(layer, m);
        }
        if let MouseEventKind::Down(MouseButton::Right) = m.kind {
            let rows = self.hits.borrow().rows;
            if let Some((r, first)) = rows
                && inside(r, m.column, m.row)
            {
                let n = first + usize::from(m.row - r.y);
                if n < self.visible_len() {
                    self.selected = n;
                    self.open_menu();
                }
            }
            return false;
        }
        let clicked = {
            let h = self.hits.borrow();
            h.clicks
                .iter()
                .find(|(r, _)| inside(*r, m.column, m.row))
                .map(|(_, c)| *c)
        };
        if let (MouseEventKind::Down(MouseButton::Left), Some(Click::Key(code))) = (m.kind, clicked)
        {
            return self.key(KeyEvent::new(code, KeyModifiers::NONE));
        }
        match m.kind {
            MouseEventKind::ScrollDown => {
                self.selected = (self.selected + WHEEL).min(self.visible_len().saturating_sub(1));
            }
            MouseEventKind::ScrollUp => self.selected = self.selected.saturating_sub(WHEEL),
            MouseEventKind::Down(MouseButton::Left) => {
                let (nav, rows, head) = {
                    let h = self.hits.borrow();
                    let nav = h
                        .nav
                        .iter()
                        .find(|(r, _)| inside(*r, m.column, m.row))
                        .map(|(_, s)| *s);
                    let head = h
                        .head
                        .iter()
                        .find(|(r, _)| inside(*r, m.column, m.row))
                        .map(|(_, c)| *c);
                    (nav, h.rows, head)
                };
                // A header cell sorts by its column; again, the other way.
                if let Some(c) = head {
                    let i = idx(self.screen);
                    match self.sort[i] {
                        Some((sc, _)) if sc == c => self.resort(0),
                        _ => {
                            self.sort[i] = Some((c, false));
                            self.resort(0);
                            self.resort(0);
                        }
                    }
                    return false;
                }
                if let Some(s) = nav {
                    if s != self.screen {
                        self.go(s);
                    }
                    return false;
                }
                if let Some((r, first)) = rows
                    && inside(r, m.column, m.row)
                {
                    let n = first + usize::from(m.row - r.y);
                    if n < self.visible_len() {
                        if n == self.selected {
                            return self.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
                        }
                        self.selected = n;
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// The rows below the screen: what was said last, else the screen's keys.
    /// A long message takes several, as long as the screen keeps its room.
    fn footer(&self, area: Rect) -> Vec<Line<'static>> {
        let width = usize::from(area.width).saturating_sub(1);
        let help = if self.filtering {
            let then = if self.held.is_empty() {
                ""
            } else {
                " · then the answer opens"
            };
            format!(
                "/ {}▏  Enter keeps · Esc clears{then}",
                sanitize(&self.filter)
            )
        } else if !self.status.is_empty() {
            sanitize(&self.status)
        } else {
            keys::footer(self.screen, width.saturating_sub(1))
        };
        let st = if self.status.contains("fail")
            || self.status.contains("HTTP 4")
            || self.status.contains("HTTP 5")
            || self.status.contains("refused")
        {
            Style::new().fg(BAD)
        } else {
            Style::new().fg(MUTED)
        };
        // (A form that was refused says why itself.)
        let told = self.form.as_ref().is_some_and(|f| f.error.is_some());
        let most = if told { 1 } else { area.height / 3 };
        let rows = wrap::rows(&Line::styled(format!(" {help}"), st), width, 1);
        wrap::upto(rows, usize::from(most), width)
    }

    pub fn draw(&self, f: &mut Frame) {
        let area = f.area();
        *self.hits.borrow_mut() = Hits::default();
        brand::paint(f, area);
        if area.width < MIN_COLS || area.height < MIN_ROWS {
            self.hits.borrow_mut().too_small = true;
            f.render_widget(
                Paragraph::new(vec![
                    Line::styled(
                        "Terminal too small",
                        Style::new().fg(WARN).add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(format!(
                        "{}×{}; needs {MIN_COLS}×{MIN_ROWS}.",
                        area.width, area.height
                    )),
                    Line::styled("Resize it, or q quits.", Style::new().fg(MUTED)),
                ])
                .wrap(Wrap { trim: true }),
                area,
            );
            brand::finish(f);
            return;
        }
        let nav = Nav::for_width(area.width);
        let said = self.footer(area);
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(u16::try_from(said.len()).unwrap_or(1)),
        ])
        .areas(area);
        self.draw_header(f, head);
        let (side, main) = match nav {
            Nav::Bar => {
                let [top, main] =
                    Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(body);
                (top, main)
            }
            Nav::Rail | Nav::Compact | Nav::Full => {
                let w = match nav {
                    Nav::Rail => RAIL,
                    Nav::Compact => 18,
                    _ => 20,
                };
                let [side, main] =
                    Layout::horizontal([Constraint::Length(w), Constraint::Min(20)]).areas(body);
                (side, main)
            }
        };
        if nav == Nav::Rail {
            self.draw_rail(f, side);
        } else {
            self.draw_nav(f, side, nav == Nav::Bar, nav == Nav::Compact);
        }
        // Main area with a gap after the sidebar; the details panel on
        // wide terminals.
        let main = if nav == Nav::Bar {
            main
        } else {
            Rect {
                x: main.x + 1,
                width: main.width.saturating_sub(1),
                ..main
            }
        };
        let (main, details) = if main.width >= DETAILS_FROM + DETAILS_W && self.has_details() {
            let [m, d] = Layout::horizontal([Constraint::Min(40), Constraint::Length(DETAILS_W)])
                .areas(main);
            (m, Some(d))
        } else {
            (main, None)
        };
        self.draw_main(f, main);
        if let Some(d) = details {
            self.draw_details(f, d);
        }
        f.render_widget(Paragraph::new(said), foot);
        // Dialogs sit between the header and the status line, which stay
        // readable; the viewer alone takes the whole screen (to copy).
        let screen = area;
        let area = Rect {
            y: area.y + 1,
            height: area.height.saturating_sub(1 + foot.height),
            ..area
        };
        if let Some((q, sel)) = &self.palette {
            draw_palette(
                f,
                area,
                (q, *sel),
                self.perms.as_deref(),
                &mut self.hits.borrow_mut(),
            );
        }
        if let Some(form) = &self.form {
            draw_form(f, area, form, &mut self.hits.borrow_mut());
        }
        if let Some((items, sel)) = &self.menu {
            draw_menu(
                f,
                area,
                self.screen,
                items,
                *sel,
                &mut self.hits.borrow_mut(),
            );
        }
        if let Some(p) = &self.picker {
            draw_picker(f, area, p, &mut self.hits.borrow_mut());
        }
        if let Some(v) = &self.viewer {
            let max = draw_viewer(f, screen, v);
            let mut h = self.hits.borrow_mut();
            h.modal = Some(screen);
            h.clicks.clear();
            h.text_max = Some(max);
        }
        if let Some(o) = &self.order {
            draw_order(f, area, o, &mut self.hits.borrow_mut());
        }
        if let Some(c) = &self.confirm {
            draw_confirm(f, area, c, self.confirm_apply, &mut self.hits.borrow_mut());
        }
        if self.help {
            let max = draw_help(f, area, self.screen, self.help_scroll);
            let mut h = self.hits.borrow_mut();
            h.modal = Some(area);
            h.clicks.clear();
            h.help_max = max;
        }
        brand::finish(f);
    }

    /// The header: product, panel address, whether the panel answers,
    /// the gateway's state, and what is paused or live. Every state is a
    /// word as well as a colour.
    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let now = Instant::now();
        let mut spans = vec![
            Span::styled(" ● ", Style::new().fg(brand::BRAND)),
            Span::styled(
                "Ployrix Gateway",
                Style::new().fg(brand::FG).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ", Style::new()),
        ];
        let (conn, tone) = match &self.conn {
            (None, Some(_)) => ("✕ unreachable".to_owned(), BAD),
            (Some(t), Some(_)) => (
                format!("▲ stale {} s", now.duration_since(*t).as_secs()),
                WARN,
            ),
            (Some(_), None) => ("● connected".to_owned(), OK),
            (None, None) => ("… connecting".to_owned(), MUTED),
        };
        spans.push(Span::styled(conn, Style::new().fg(tone)));
        let status =
            [Screen::Overview, Screen::Upstreams]
                .iter()
                .find_map(|s| match &self.data[idx(*s)] {
                    Data::Ready(v) => Some(v.clone()),
                    _ => None,
                });
        if let Some(v) = status {
            let ok = v["config_error"].is_null();
            spans.push(Span::styled("  gateway ", Style::new().fg(MUTED)));
            spans.push(Span::styled(
                if ok {
                    "● running"
                } else {
                    "✕ configuration error"
                },
                Style::new().fg(if ok { OK } else { BAD }),
            ));
            if !v["revision"].is_null() {
                spans.push(Span::styled(
                    format!("  rev {}", sanitize(&s(&v["revision"]))),
                    Style::new().fg(MUTED),
                ));
            }
        }
        if self.paused {
            spans.push(Span::styled(
                "  ⏸ PAUSED",
                Style::new().fg(WARN).add_modifier(Modifier::BOLD),
            ));
        }
        if self.screen == Screen::Traffic {
            spans.push(Span::styled(
                format!("  {}", self.traffic_mode(now)),
                Style::new().fg(brand::BUSY),
            ));
        }
        let left: usize = spans.iter().map(|x| input::width(&x.content)).sum();
        let target = sanitize(&self.target);
        let right = format!("{target}  ? keys · Ctrl-K commands ");
        let room = usize::from(area.width).saturating_sub(left);
        let right = if input::width(&right) + 2 <= room {
            right
        } else if input::width(&target) + 3 <= room {
            format!("{target} ")
        } else {
            String::new()
        };
        let pad = room.saturating_sub(input::width(&right));
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(right, Style::new().fg(MUTED)));
        f.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::new().bg(brand::SIDEBAR)),
            area,
        );
    }

    /// Whether the screen in front is a table whose selected row the
    /// details panel can show.
    fn has_details(&self) -> bool {
        !matches!(
            self.screen,
            Screen::Overview | Screen::Topology | Screen::Inspector
        ) && matches!(self.data[idx(self.screen)], Data::Ready(_))
    }

    /// Every column of the selected row, one under the other, with what
    /// the screen's keys can do with it.
    fn draw_details(&self, f: &mut Frame, area: Rect) {
        let Data::Ready(v) = &self.data[idx(self.screen)] else {
            return;
        };
        let r = rows(self.screen, v);
        let vis = self.shown(&r.rows);
        let mut lines = Vec::new();
        match vis.get(self.selected) {
            Some(cells) => {
                for (h, c) in r.head.iter().zip(cells.iter()) {
                    let head = if h.is_empty() { "state" } else { h };
                    lines.push(Line::styled(
                        format!(" {}", head.to_lowercase()),
                        Style::new().fg(MUTED),
                    ));
                    let st = match table::tone(h, c) {
                        Tone::Good => Style::new().fg(OK),
                        Tone::Warn => Style::new().fg(WARN),
                        Tone::Bad => Style::new().fg(BAD).add_modifier(Modifier::BOLD),
                        Tone::Quiet => Style::new().fg(MUTED),
                        Tone::Plain => Style::new().fg(brand::FG),
                    };
                    let text = if c.is_empty() {
                        "-".to_owned()
                    } else {
                        sanitize(c)
                    };
                    lines.push(Line::styled(format!("   {text}"), st));
                }
            }
            None => lines.push(Line::styled(" nothing selected", Style::new().fg(MUTED))),
        }
        let acts = keys::on(self.screen);
        if !acts.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                " actions  (. or right click)",
                Style::new().fg(MUTED),
            ));
            for (k, _, what) in acts.iter().take(8) {
                lines.push(Line::from(vec![
                    Span::styled(format!("   {k:<8}"), Style::new().fg(brand::BRAND_INK)),
                    Span::styled(what.to_string(), Style::new().fg(brand::FG)),
                ]));
            }
        }
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::new()
                    .borders(ratatui::widgets::Borders::LEFT)
                    .border_style(Style::new().fg(brand::BAR))
                    .title(" Details ")
                    .style(Style::new().bg(brand::BG)),
            ),
            area,
        );
    }

    /// The sidebar as a rail: the brand dot, then each screen's key and
    /// initial; the main area's title names the screen in front.
    fn draw_rail(&self, f: &mut Frame, area: Rect) {
        f.render_widget(Block::new().style(Style::new().bg(brand::SIDEBAR)), area);
        let mut lines = vec![
            Line::styled("  ●", Style::new().fg(brand::BRAND)),
            Line::raw(""),
        ];
        let mut hits = self.hits.borrow_mut();
        for (n, s) in Screen::ALL.iter().enumerate() {
            let y = area.y + u16::try_from(lines.len()).unwrap_or(u16::MAX);
            if y >= area.y.saturating_add(area.height) {
                break;
            }
            hits.nav.push((Rect::new(area.x, y, area.width, 1), *s));
            let text = format!(" {} {}", screen_key(n), &s.title()[..1]);
            let style = if *s == self.screen {
                brand::nav_selected()
            } else {
                Style::new().fg(brand::FG)
            };
            // A problem shows as a dot in the rail's last cell.
            let dot = match self.badge(*s) {
                Some((_, c)) if *s != self.screen => {
                    Span::styled("●", Style::new().fg(c).add_modifier(Modifier::BOLD))
                }
                Some(_) => Span::styled("●", style),
                None => Span::styled(" ", style),
            };
            lines.push(Line::from(vec![Span::styled(text, style), dot]));
        }
        drop(hits);
        f.render_widget(Paragraph::new(lines), area);
    }

    fn draw_nav(&self, f: &mut Frame, area: Rect, narrow: bool, compact: bool) {
        if narrow {
            let mut x = area.x;
            let mut hits = self.hits.borrow_mut();
            let spans: Vec<Span> = Screen::ALL
                .iter()
                .enumerate()
                .map(|(n, s)| {
                    let st = if *s == self.screen {
                        brand::nav_selected()
                    } else {
                        Style::new().fg(brand::FG)
                    };
                    let text = format!(" {}{} ", screen_key(n), &s.title()[..1]);
                    let w = u16::try_from(text.chars().count()).unwrap_or(0);
                    hits.nav.push((Rect::new(x, area.y, w, 1), *s));
                    x = x.saturating_add(w);
                    Span::styled(text, st)
                })
                .collect();
            drop(hits);
            f.render_widget(
                Paragraph::new(Line::from(spans)).style(Style::new().bg(brand::SIDEBAR)),
                area,
            );
            return;
        }
        // The logo heads the sidebar when the screen is tall enough to show
        // it and every screen's entry; otherwise the name with the brand dot.
        // The sidebar has its own ground; a margin keeps the entries off
        // the window's edge.
        f.render_widget(Block::new().style(Style::new().bg(brand::SIDEBAR)), area);
        let inner = area.inner(ratatui::layout::Margin::new(1, 1));
        let entries = Screen::ALL.len() as u16;
        let mut head: Vec<Line> = Vec::new();
        if compact {
            // The header names the product; the list starts at the top.
        } else if inner.height >= brand::MARK_SIZE.1 + 1 + entries {
            head.extend(brand::logo("Gateway", None));
        } else {
            head.push(Line::from(vec![
                Span::styled("● ", Style::new().fg(brand::BRAND)),
                Span::styled("Ployrix", Style::new().add_modifier(Modifier::BOLD)),
                Span::styled(" Gateway", Style::new().fg(MUTED)),
            ]));
        }
        if !compact {
            head.push(Line::raw(""));
        }
        let [top, list] =
            Layout::vertical([Constraint::Length(head.len() as u16), Constraint::Min(1)])
                .areas(inner);
        f.render_widget(Paragraph::new(head), top);
        {
            let mut hits = self.hits.borrow_mut();
            for (n, s) in Screen::ALL.iter().enumerate() {
                let y = list.y + u16::try_from(n).unwrap_or(u16::MAX);
                if y < list.y.saturating_add(list.height) {
                    hits.nav.push((Rect::new(area.x, y, area.width, 1), *s));
                }
            }
        }
        let items: Vec<ListItem> = Screen::ALL
            .iter()
            .enumerate()
            .map(|(n, s)| {
                let width = usize::from(inner.width);
                let badge = self.badge(*s).map(|(n, c)| {
                    (
                        if compact {
                            " ●".to_owned()
                        } else {
                            format!(" ●{n}")
                        },
                        c,
                    )
                });
                let badge_w = badge.as_ref().map_or(0, |(t, _)| t.chars().count());
                if *s == self.screen {
                    // The whole row in brand orange.
                    let mark = if self.nav_focus { '›' } else { ' ' };
                    let label = format!("{mark}{} {}", screen_key(n), s.title());
                    let w = width.saturating_sub(badge_w);
                    let mut spans =
                        vec![Span::styled(format!("{label:<w$}"), brand::nav_selected())];
                    if let Some((t, _)) = badge {
                        spans.push(Span::styled(t, brand::nav_selected()));
                    }
                    ListItem::new(Line::from(spans))
                } else {
                    let mut spans = vec![
                        Span::styled(format!(" {} ", screen_key(n)), Style::new().fg(MUTED)),
                        Span::styled(s.title(), Style::new().fg(brand::FG)),
                    ];
                    if let Some((t, c)) = badge {
                        spans.push(Span::styled(
                            t,
                            Style::new().fg(c).add_modifier(Modifier::BOLD),
                        ));
                    }
                    ListItem::new(Line::from(spans))
                }
            })
            .collect();
        f.render_widget(List::new(items), list);
    }

    /// " · STALE, last updated 42 s ago" when the screen shows data a
    /// refresh failed to replace.
    pub fn stale_note(&self, now: Instant) -> String {
        let i = idx(self.screen);
        match (self.stale[i], self.good_at[i]) {
            (true, Some(t)) => format!(
                " · STALE, last updated {} s ago",
                now.duration_since(t).as_secs()
            ),
            (true, None) => " · STALE".into(),
            _ => String::new(),
        }
    }

    fn draw_main(&self, f: &mut Frame, area: Rect) {
        let i = idx(self.screen);
        let stale = self.stale_note(Instant::now());
        let block = Block::new().title(format!(" {} ", self.screen.title()));
        match &self.data[i] {
            Data::Empty if self.screen == Screen::Inspector => f.render_widget(
                Paragraph::new(vec![
                    Line::raw(if self.in_flight[i] {
                        "asking the gateway…"
                    } else {
                        "Which route does a request get? i asks: host, path and method."
                    }),
                    Line::styled(
                        "The running gateway answers from its live routers; nothing changes.",
                        Style::new().fg(MUTED),
                    ),
                ])
                .wrap(Wrap { trim: true })
                .block(block),
                area,
            ),
            Data::Empty => f.render_widget(Paragraph::new("loading…").block(block), area),
            Data::Failed(e) => f.render_widget(
                Paragraph::new(vec![
                    Line::styled(sanitize(e), Style::new().fg(BAD)),
                    Line::styled("r retries; q quits", Style::new().fg(MUTED)),
                ])
                .wrap(Wrap { trim: true })
                .block(block),
                area,
            ),
            Data::Ready(v) => {
                if self.screen == Screen::Overview {
                    self.draw_overview(f, area, v, &stale);
                    return;
                }
                let notes = summary(self.screen, v);
                let area = if notes.is_empty() {
                    area
                } else {
                    // Whole where that leaves the table half of the room.
                    let width = usize::from(area.width);
                    let broken = notes.iter().map(|n| {
                        let line = Line::styled(format!(" {n}"), Style::new().fg(MUTED));
                        wrap::rows(&line, width, 3)
                    });
                    let half = usize::from(area.height / 2);
                    let lines = wrap::share(broken.collect(), half, width);
                    let [top, rest] = Layout::vertical([
                        Constraint::Length(lines.len() as u16),
                        Constraint::Min(1),
                    ])
                    .areas(area);
                    f.render_widget(Paragraph::new(lines), top);
                    rest
                };
                let r = rows(self.screen, v);
                let vis = self.shown(&r.rows);
                if vis.is_empty() {
                    let msg = if r.rows.is_empty() {
                        empty_hint(self.screen)
                    } else {
                        "No row matches the filter. Esc clears it."
                    };
                    f.render_widget(
                        Paragraph::new(msg)
                            .style(Style::new().fg(MUTED))
                            .wrap(Wrap { trim: true })
                            .block(block),
                        area,
                    );
                    return;
                }
                if self.screen == Screen::Topology {
                    self.draw_topology(f, area, v, &vis, r.rows.len(), &stale);
                    return;
                }
                // Columns sized to what they hold; a value cut to fit ends
                // in an ellipsis. Status words are coloured by meaning.
                // The sorted column's header says which way; the widths
                // make room for the arrow.
                let labels: Vec<String> = r
                    .head
                    .iter()
                    .enumerate()
                    .map(|(c, h)| match self.sort[i] {
                        Some((sc, desc)) if sc == c => {
                            format!("{h}{}", if desc { "▼" } else { "▲" })
                        }
                        _ => (*h).to_string(),
                    })
                    .collect();
                let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                // Room left by the left padding (1), the selection mark (2)
                // and the wider gaps (2 instead of the 1 `widths` counts).
                let gaps = u16::try_from(r.head.len().saturating_sub(1)).unwrap_or(0);
                let w = table::widths(
                    &label_refs,
                    &vis,
                    area.width.saturating_sub(3).saturating_sub(gaps),
                );
                let numeric = table::numeric_columns(&r.head, &vis);
                let widths: Vec<Constraint> = w.iter().map(|x| Constraint::Length(*x)).collect();
                let rows: Vec<Row> = vis
                    .iter()
                    .enumerate()
                    .map(|(n, cells)| {
                        let ground = if n % 2 == 1 { brand::STRIPE } else { brand::BG };
                        Row::new(cells.iter().enumerate().map(|(c, text)| {
                            let width = w.get(c).copied().unwrap_or(0);
                            let head = r.head.get(c).copied().unwrap_or("");
                            let st = match table::tone(head, text) {
                                Tone::Plain => Style::new(),
                                Tone::Quiet => Style::new().fg(MUTED),
                                Tone::Good => Style::new().fg(OK),
                                Tone::Warn => Style::new().fg(WARN),
                                Tone::Bad => Style::new().fg(BAD).add_modifier(Modifier::BOLD),
                            };
                            let shown = table::fit(text, width);
                            // Numbers line up on the right.
                            let shown = if numeric.get(c).copied().unwrap_or(false) {
                                format!("{shown:>w$}", w = usize::from(width))
                            } else {
                                shown
                            };
                            Cell::from(shown).style(st)
                        }))
                        .style(Style::new().bg(ground))
                    })
                    .collect();
                let mode = if self.screen == Screen::Traffic {
                    format!(" · {}", self.traffic_mode(Instant::now()))
                } else {
                    String::new()
                };
                let title = format!(
                    " {}{mode} · {} of {}{stale} ",
                    self.screen.title(),
                    vis.len(),
                    r.rows.len()
                );
                // The table scrolls to keep the selected row in view.
                let mut state = TableState::new().with_selected(Some(self.selected));
                f.render_stateful_widget(
                    Table::new(rows, widths)
                        .header(
                            Row::new(labels.iter().enumerate().map(|(c, h)| {
                                let width = usize::from(w.get(c).copied().unwrap_or(0));
                                let h = h.clone();
                                if numeric.get(c).copied().unwrap_or(false) {
                                    format!("{h:>width$}")
                                } else {
                                    h
                                }
                            }))
                            .style(
                                Style::new()
                                    .fg(MUTED)
                                    .bg(brand::SIDEBAR)
                                    .add_modifier(Modifier::BOLD),
                            ),
                        )
                        .column_spacing(2)
                        // Ground and weight only, so the orange mark and
                        // the cells' status colours stay.
                        .row_highlight_style(
                            Style::new()
                                .bg(brand::SELECTED)
                                .add_modifier(Modifier::BOLD),
                        )
                        .highlight_symbol(Span::styled("▌ ", Style::new().fg(brand::BRAND)))
                        .highlight_spacing(ratatui::widgets::HighlightSpacing::Always)
                        .block(
                            Block::new()
                                .title(Span::styled(
                                    title,
                                    Style::new().add_modifier(Modifier::BOLD),
                                ))
                                .padding(ratatui::widgets::Padding::left(1)),
                        ),
                    area,
                    &mut state,
                );
                // The header cells: after the padding (1) and the mark (2),
                // each column then a two-cell gap.
                {
                    let mut hits = self.hits.borrow_mut();
                    let mut x = area.x.saturating_add(3);
                    for (c, width) in w.iter().enumerate() {
                        hits.head
                            .push((Rect::new(x, area.y.saturating_add(1), *width, 1), c));
                        x = x.saturating_add(*width).saturating_add(2);
                    }
                }
                // Below the title and the header row.
                self.hits.borrow_mut().rows = Some((
                    Rect::new(
                        area.x,
                        area.y.saturating_add(2),
                        area.width,
                        area.height.saturating_sub(2),
                    ),
                    state.offset(),
                ));
            }
        }
    }

    /// The topology tree: coloured by health, scrolled to the selection.
    fn draw_topology(
        &self,
        f: &mut Frame,
        area: Rect,
        v: &Value,
        vis: &[&Vec<String>],
        all: usize,
        stale: &str,
    ) {
        let tones: std::collections::HashMap<String, topology::Tone> = topology::lines(v)
            .iter()
            .map(|l| (topology::indented(l), l.tone))
            .collect();
        let visible = usize::from(area.height.saturating_sub(1)).max(1);
        let first = window(self.selected, vis.len(), visible);
        self.hits.borrow_mut().rows = Some((
            Rect::new(
                area.x,
                area.y.saturating_add(1),
                area.width,
                area.height.saturating_sub(1),
            ),
            first,
        ));
        let lines: Vec<Line> = vis
            .iter()
            .enumerate()
            .skip(first)
            .take(visible)
            .map(|(k, row)| {
                let text = row.first().cloned().unwrap_or_default();
                let mut st = match tones.get(&text) {
                    Some(topology::Tone::Ok) => Style::new().fg(OK),
                    Some(topology::Tone::Bad) => Style::new().fg(BAD),
                    Some(topology::Tone::Warn) => Style::new().fg(WARN),
                    Some(topology::Tone::Muted) => Style::new().fg(MUTED),
                    _ => Style::new(),
                };
                if k == self.selected {
                    st = st.bg(brand::SELECTED).add_modifier(Modifier::BOLD);
                }
                Line::styled(format!(" {text}"), st)
            })
            .collect();
        f.render_widget(
            Paragraph::new(lines).block(
                Block::new().title(format!(" Topology · {} of {all} lines{stale} ", vis.len())),
            ),
            area,
        );
    }

    fn draw_overview(&self, f: &mut Frame, area: Rect, v: &Value, stale: &str) {
        let ok = v["config_error"].is_null();
        let mut lines = vec![
            Line::from(vec![
                Span::raw(" Gateway  "),
                Span::styled(
                    if ok {
                        "● running"
                    } else {
                        "● configuration error"
                    },
                    Style::new().fg(if ok { OK } else { BAD }),
                ),
            ]),
            Line::raw(""),
        ];
        let row = |label: &str, value: String, st: Style| {
            Line::from(vec![
                Span::styled(format!(" {label:<18}"), Style::new().fg(MUTED)),
                Span::styled(value, st),
            ])
        };
        for (label, key) in [
            ("Node", "node_id"),
            ("Version", "version"),
            ("Revision", "revision"),
            ("Generation", "generation"),
            ("Uptime (s)", "uptime_seconds"),
        ] {
            if !v[key].is_null() {
                lines.push(row(label, s(&v[key]), Style::new()));
            }
        }
        if let Some(t) = v["applied_at_unix"].as_i64() {
            lines.push(row(
                "Applied",
                format!("{} UTC", table::utc(t)),
                Style::new(),
            ));
        }
        lines.push(Line::raw(""));
        let listeners: Vec<String> = arr(&v["listeners"])
            .map(|l| match l {
                Value::String(_) => s(l),
                _ => format!("{} {}", s(&l["name"]), s(&l["address"])),
            })
            .collect();
        if !listeners.is_empty() {
            lines.push(row("Listeners", listeners.join(", "), Style::new()));
        }
        if !v["routes"].is_null() {
            lines.push(row("Routes", s(&v["routes"]), Style::new()));
        }
        if v["routes"] == 0 {
            lines.insert(
                0,
                Line::from(vec![
                    Span::raw(" No sites yet. Press "),
                    Span::styled("a", Style::new().fg(brand::BUSY).bold()),
                    Span::raw(" to add a domain: its name, where it runs, HTTPS."),
                ]),
            );
            lines.insert(1, Line::raw(""));
        }
        if let Some(text) = certificate_summary(v) {
            lines.push(row("Certificates", text, Style::new()));
        }
        if !v["open_connections"].is_null() {
            lines.push(row(
                "Open connections",
                s(&v["open_connections"]),
                Style::new(),
            ));
        }
        // Responses and 5xx per second over the last readings.
        if let Some((rps, fps)) = self.rates.back().copied() {
            let w = usize::from(area.width.saturating_sub(34)).clamp(8, RATE_POINTS);
            let skip = self.rates.len().saturating_sub(w);
            let chart =
                |pick: fn(&(f64, f64)) -> f64| spark(self.rates.iter().skip(skip).map(pick));
            lines.push(Line::from(vec![
                Span::styled(format!(" {:<18}", "Responses/s"), Style::new().fg(MUTED)),
                Span::styled(chart(|p| p.0), Style::new().fg(brand::BUSY)),
                Span::raw(format!("  {rps:.1}")),
            ]));
            let bad = fps > 0.0;
            lines.push(Line::from(vec![
                Span::styled(format!(" {:<18}", "5xx/s"), Style::new().fg(MUTED)),
                Span::styled(
                    chart(|p| p.1),
                    Style::new().fg(if bad { BAD } else { brand::FAINT }),
                ),
                Span::styled(
                    format!("  {fps:.1}"),
                    Style::new().fg(if bad { BAD } else { brand::FG }),
                ),
            ]));
        }
        // Target health across upstreams, with each target that is down.
        let targets: Vec<(String, &Value)> = arr(&v["upstreams"])
            .flat_map(|u| arr(&u["targets"]).map(move |t| (s(&u["id"]), t)))
            .collect();
        if !targets.is_empty() {
            use ployrix_gateway_admin::topology::{health_counts, target_health};
            let down: Vec<&(String, &Value)> = targets
                .iter()
                .filter(|(_, t)| !matches!(target_health(t), Some("healthy" | "unchecked")))
                .collect();
            let all_checked = targets
                .iter()
                .all(|(_, t)| target_health(t) == Some("healthy"));
            // Unchecked targets are not counted as healthy: their upstream
            // has no health check, so nothing vouches for them.
            lines.push(row(
                "Upstream targets",
                health_counts(targets.iter().map(|(_, t)| target_health(t))),
                Style::new().fg(if !down.is_empty() {
                    BAD
                } else if all_checked {
                    OK
                } else {
                    MUTED
                }),
            ));
            for (u, t) in down.iter().take(8) {
                lines.push(Line::styled(
                    format!(
                        "   ✕ {u} {} {}",
                        s(&t["address"]),
                        if target_health(t) == Some("failing") {
                            "failing"
                        } else {
                            "down"
                        }
                    ),
                    Style::new().fg(BAD),
                ));
            }
            if down.len() > 8 {
                lines.push(Line::styled(
                    format!("   … {} more on the Upstreams screen", down.len() - 8),
                    Style::new().fg(MUTED),
                ));
            }
        }
        if !v["last_rejected"].is_null() {
            lines.push(Line::raw(""));
            lines.push(row(
                "Last refused",
                v["last_rejected"]["error"]
                    .as_str()
                    .map_or_else(|| s(&v["last_rejected"]), sanitize),
                Style::new().fg(WARN),
            ));
        }
        // The stored configuration has parts this build cannot run.
        if let Some(n) = v["left_out_total"].as_u64().filter(|n| *n > 0) {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                format!(
                    " {n} part(s) of the stored configuration are NOT served: this build has no AI gateway, or they trust nearly every peer as a proxy (see /status)"
                ),
                Style::new().fg(BAD),
            ));
        }
        if let Some(e) = v["config_error"].as_str() {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                format!(" {}", sanitize(e)),
                Style::new().fg(BAD),
            ));
        }
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(Block::new().title(Span::styled(
                    format!(" Overview{stale} "),
                    if stale.is_empty() {
                        Style::new()
                    } else {
                        Style::new().fg(BAD)
                    },
                ))),
            area,
        );
    }
}

/// The digit that opens screen `n` (`1`-`9`, then `0`); later screens are
/// reached with `Tab` or the palette.
fn screen_key(n: usize) -> String {
    if n < 10 {
        ((n + 1) % 10).to_string()
    } else {
        "·".into()
    }
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

/// The first of `visible` rows to show so that row `at` is in view.
fn window(at: usize, len: usize, visible: usize) -> usize {
    if visible == 0 || len <= visible {
        return 0;
    }
    at.saturating_sub(visible / 2).min(len - visible)
}

fn draw_palette(
    f: &mut Frame,
    area: Rect,
    (q, sel): (&str, usize),
    perms: Option<&[String]>,
    hits: &mut Hits,
) {
    let r = centered(area, 72, 18);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let cmds = palette_matches(q, perms);
    let inner = r.inner(ratatui::layout::Margin::new(1, 1));
    let [input_row, list, foot] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    let v = input::view(
        &sanitize(q),
        q.len(),
        usize::from(input_row.width.saturating_sub(4)),
        false,
    );
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(" › ", Style::new().fg(brand::BRAND_INK)),
                Span::styled(v.text.clone(), Style::new().fg(brand::FG)),
            ]),
            Line::styled(
                "─".repeat(usize::from(input_row.width)),
                Style::new().fg(brand::BAR),
            ),
        ]),
        input_row,
    );
    f.set_cursor_position((
        input_row.x + 3 + u16::try_from(v.cursor).unwrap_or(0),
        input_row.y,
    ));
    let visible = usize::from(list.height);
    let first = window(sel, cmds.len(), visible);
    let mut lines = Vec::new();
    for (k, (n, c, lack)) in cmds.iter().enumerate().skip(first).take(visible) {
        // A refused command says which permission it needs, in place of
        // its key: readable without colour.
        let key = match lack {
            Some(p) => format!("needs {p}"),
            None => shortcut(c),
        };
        let w = usize::from(list.width).saturating_sub(key.chars().count() + 3);
        let name: String = if n.chars().count() > w {
            n.chars().take(w.saturating_sub(1)).chain(['…']).collect()
        } else {
            n.clone()
        };
        let st = match (k == sel, lack.is_some()) {
            (true, _) => brand::selected(),
            (false, true) => Style::new().fg(MUTED),
            (false, false) => Style::new().fg(brand::FG),
        };
        let pad =
            usize::from(list.width).saturating_sub(name.chars().count() + key.chars().count() + 2);
        lines.push(Line::from(vec![
            Span::styled(format!(" {name}{}", " ".repeat(pad)), st),
            Span::styled(format!("{key} "), st.fg(MUTED)),
        ]));
        let y = list.y + u16::try_from(k - first).unwrap_or(0);
        hits.clicks
            .push((Rect::new(list.x, y, list.width, 1), Click::Item(k)));
    }
    if cmds.is_empty() {
        lines.push(Line::styled(
            " No command matches. Backspace or Ctrl-U to change the search.",
            Style::new().fg(MUTED),
        ));
    }
    f.render_widget(Paragraph::new(lines), list);
    f.render_widget(
        Paragraph::new(Line::styled(
            match cmds.iter().filter(|e| e.2.is_some()).count() {
                0 => format!(
                    " {} commands · ↑↓ select · Enter run · Esc close",
                    cmds.len()
                ),
                n => format!(
                    " {} commands, {n} not allowed for this credential · Enter run · Esc close",
                    cmds.len()
                ),
            },
            Style::new().fg(MUTED),
        )),
        foot,
    );
    f.render_widget(
        Block::bordered()
            .title(" Commands ")
            .border_style(brand::focus()),
        r,
    );
}

/// Buttons on one line, each registered as a click on the key it names.
/// `labels` are (text, key, primary).
fn buttons(hits: &mut Hits, area: Rect, labels: &[(&str, KeyCode, bool)]) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    let mut x = area.x + 1;
    for (text, key, primary) in labels {
        let t = format!(" {text} ");
        let w = u16::try_from(input::width(&t)).unwrap_or(0);
        if x.saturating_add(w) > area.x.saturating_add(area.width) {
            break;
        }
        hits.clicks
            .push((Rect::new(x, area.y, w, 1), Click::Key(*key)));
        let st = if *primary {
            brand::chosen()
        } else {
            Style::new().fg(brand::FG).bg(brand::BAR)
        };
        spans.push(Span::styled(t, st));
        spans.push(Span::raw("  "));
        x = x.saturating_add(w + 2);
    }
    Line::from(spans)
}

/// What stands beside a field's label: the signs of a choice, and the key
/// that browses for a folder. The key alone where the label needs the room.
fn form_hint(form: &Form, k: usize, label: &str, cols: usize) -> String {
    let choice = form.choices.get(k).is_some_and(|c| !c.is_empty());
    let mut hint = if choice { "  ◂▸" } else { "" }.to_owned();
    if form.folders.contains(&k) {
        hint.push_str("  Ctrl-O");
        if input::width(label) + input::width(&hint) + 7 <= cols {
            hint.push_str(" browse");
        }
    }
    hint
}

fn draw_form(f: &mut Frame, area: Rect, form: &Form, hits: &mut Hits) {
    let width = area.width.min(78);
    let inner_w = usize::from(width.saturating_sub(2));
    // A label and what stands beside it take one row. One that is too long
    // for that is cut, but in front it goes on below: it says what the
    // field takes.
    let labels: Vec<(Vec<Line>, String)> = form
        .fields
        .iter()
        .enumerate()
        .map(|(k, (label, _))| {
            let hint = form_hint(form, k, label, inner_w.saturating_sub(1));
            let cols = inner_w.saturating_sub(1 + input::width(&hint));
            let rows = wrap::rows(&Line::raw(*label), cols, 2);
            let most = if k == form.at { rows.len() } else { 1 };
            (wrap::upto(rows, most, cols), hint)
        })
        .collect();
    let below = labels.get(form.at).map_or(0, |(rows, _)| rows.len() - 1);
    // The error as rows of the form, with as many as leave the field in
    // front its place.
    let most = usize::from(area.height).saturating_sub(6 + below).max(1);
    let error = form.too_long.as_ref().or(form.error.as_ref());
    let error = error.map_or_else(Vec::new, |e| {
        let line = Line::styled(sanitize(e), Style::new().fg(BAD));
        let cols = inner_w.saturating_sub(3).max(10);
        wrap::upto(wrap::rows(&line, cols, 0), most, cols)
    });
    let error_lines = error.len();
    let want = (form.fields.len() as u16)
        .saturating_mul(2)
        .saturating_add(4)
        .saturating_add((below + error_lines) as u16);
    let r = centered(area, width, want);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let inner = r.inner(ratatui::layout::Margin::new(1, 1));
    // Two rows per field; only the fields around the cursor when the form
    // is taller than the screen.
    let room = usize::from(inner.height).saturating_sub(2 + below + error_lines) / 2;
    let first = window(form.at, form.fields.len(), room.max(1));
    let cols = inner.width.saturating_sub(4);
    let mut lines = Vec::new();
    let mut cursor = None;
    let shown = form.fields.iter().zip(labels).enumerate();
    for (k, ((_, value), (label, hint))) in shown.skip(first).take(room.max(1)) {
        let here = k == form.at;
        let y = inner.y + u16::try_from(lines.len()).unwrap_or(u16::MAX);
        if form.choices.get(k).is_some_and(|c| !c.is_empty()) {
            // ◂ and ▸ after the label, three cells each so they are easy
            // to hit; registered before the field so they win.
            let label_w = label.first().map_or(0, Line::width);
            let hx = inner.x + 1 + u16::try_from(label_w).unwrap_or(0) + 1;
            hits.clicks
                .push((Rect::new(hx, y, 2, 1), Click::Cycle { field: k, by: -1 }));
            hits.clicks
                .push((Rect::new(hx + 2, y, 2, 1), Click::Cycle { field: k, by: 1 }));
        }
        let label_style = if here {
            Style::new()
                .fg(brand::BRAND_INK)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(MUTED)
        };
        for (n, row) in label.into_iter().enumerate() {
            let mark = if here && n == 0 { "›" } else { " " };
            let mut spans = vec![Span::styled(mark, Style::new().fg(brand::BRAND_INK))];
            spans.extend(row.spans.into_iter().map(|s| s.style(label_style)));
            if n == 0 {
                spans.push(Span::styled(hint.clone(), Style::new().fg(brand::FAINT)));
            }
            lines.push(Line::from(spans));
        }
        let secret = matches!(&form.secret, Some((i, _)) if *i == k);
        let text: String = match &form.secret {
            Some((i, p)) if *i == k => p.0.as_str().to_owned(),
            _ => sanitize_all(value),
        };
        let at = if here { form.cursor_at() } else { text.len() };
        // A sanitized value may be shorter than the stored one; the cursor
        // follows the stored text only where the two agree.
        let at = if secret || text == *value {
            at
        } else {
            text.len()
        };
        let v = input::view(&text, at, usize::from(cols), secret);
        let field_style = if here {
            brand::selected()
        } else {
            Style::new().fg(brand::FG).bg(brand::STRIPE)
        };
        // A selected value (typing replaces it) is reversed and
        // underlined: told apart without colour too.
        let text_style = if here && form.all_selected() {
            field_style.add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
        } else {
            field_style
        };
        let pad = usize::from(cols).saturating_sub(input::width(&v.text));
        lines.push(Line::from(vec![
            Span::styled(if v.left { " ‹" } else { "  " }, Style::new().fg(MUTED)),
            Span::styled(v.text.clone(), text_style),
            Span::styled(" ".repeat(pad), field_style),
            Span::styled(if v.right { "›" } else { " " }, Style::new().fg(MUTED)),
        ]));
        let x = inner.x + 2;
        let field = Click::Field { field: k, x, cols };
        let bottom = inner.y + u16::try_from(lines.len()).unwrap_or(u16::MAX);
        let area = Rect::new(inner.x, y, inner.width, bottom.saturating_sub(y));
        hits.clicks.push((area, field));
        if here {
            let at = x + u16::try_from(v.cursor).unwrap_or(0);
            cursor = Some((at, bottom.saturating_sub(1)));
        }
    }
    let more = if form.fields.len() > room.max(1) {
        format!(" · field {} of {}", form.at + 1, form.fields.len())
    } else {
        String::new()
    };
    for (k, mut e) in error.into_iter().enumerate() {
        let mark = if k == 0 { " ! " } else { "   " };
        e.spans.insert(0, Span::styled(mark, Style::new().fg(BAD)));
        lines.push(e);
    }
    lines.push(Line::styled(
        format!(" Tab/↑↓ field · ←→ choose · Space yes/no{more}"),
        Style::new().fg(MUTED),
    ));
    let by = inner.y + u16::try_from(lines.len()).unwrap_or(u16::MAX);
    lines.push(buttons(
        hits,
        Rect::new(
            inner.x,
            by.min(inner.bottom().saturating_sub(1)),
            inner.width,
            1,
        ),
        &[
            ("Preview  Enter", KeyCode::Enter, true),
            ("Cancel  Esc", KeyCode::Esc, false),
        ],
    ));
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(format!(" {} ", form.title))
                .border_style(brand::focus()),
        ),
        r,
    );
    if let Some((x, y)) = cursor
        && x < r.right()
        && y < r.bottom()
    {
        // The terminal's own cursor: input methods and screen readers
        // follow it.
        f.set_cursor_position((x, y));
    }
}

fn draw_picker(f: &mut Frame, area: Rect, p: &picker::Picker, hits: &mut Hits) {
    let r = centered(area, 70, 20);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let width = usize::from(r.width.saturating_sub(2));
    let (title, rows) = p.lines();
    let title = wrap::end(&title, width.saturating_sub(17));
    let visible = usize::from(r.height.saturating_sub(4));
    let first = window(p.at, rows.len(), visible.max(1));
    for k in 0..rows.len().saturating_sub(first).min(visible.max(1)) {
        let y = r.y + 1 + u16::try_from(k).unwrap_or(0);
        hits.clicks.push((
            Rect::new(r.x + 1, y, r.width.saturating_sub(2), 1),
            Click::Item(first + k),
        ));
    }
    let mut lines: Vec<Line> = rows
        .into_iter()
        .skip(first)
        .take(visible.max(1))
        .map(|(text, selected, file)| {
            let st = if selected {
                brand::selected()
            } else if file {
                Style::new().fg(MUTED)
            } else {
                Style::new()
            };
            let line = Line::styled(text, st);
            if line.width() > width {
                wrap::cut(line, width)
            } else {
                line
            }
        })
        .collect();
    if let Some(why) = p.problem() {
        let why = Line::styled(format!(" {why}"), Style::new().fg(BAD));
        lines = wrap::upto(wrap::rows(&why, width, 1), visible.max(1), width);
    } else if lines.is_empty() {
        lines.push(Line::styled(" (no folder here)", Style::new().fg(MUTED)));
    }
    lines.push(Line::styled(
        " ↑↓ select · Enter or a second click opens it",
        Style::new().fg(MUTED),
    ));
    let by = r.y + 1 + u16::try_from(lines.len()).unwrap_or(0);
    lines.push(buttons(
        hits,
        Rect::new(
            r.x + 1,
            by.min(r.bottom().saturating_sub(2)),
            r.width.saturating_sub(2),
            1,
        ),
        &[
            ("Choose  c", KeyCode::Char('c'), true),
            ("Up  ⌫", KeyCode::Backspace, false),
            ("Close  Esc", KeyCode::Esc, false),
        ],
    ));
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(format!(" Server folder: {title} "))
                .border_style(brand::focus()),
        ),
        r,
    );
}

/// The viewer: no side borders, so lines can be selected and copied as
/// they are; one longer than the window goes on in the next row. Returns
/// how far it can scroll at this size.
fn draw_viewer(f: &mut Frame, area: Rect, v: &Viewer) -> usize {
    brand::paint(f, area);
    let [head, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    f.render_widget(
        Paragraph::new(Line::styled(
            format!(" {} ", sanitize(&v.title)),
            Style::new().fg(brand::FG).bg(brand::BAR),
        )),
        head,
    );
    let rows: Vec<Line> = v
        .lines
        .iter()
        .flat_map(|l| {
            let line = Line::raw(l.clone());
            wrap::rows(&line, usize::from(body.width), wrap::hang(l))
        })
        .collect();
    let (total, room) = (rows.len(), usize::from(body.height));
    let max = total.saturating_sub(room);
    let first = v.scroll.min(max);
    let shown: Vec<Line> = rows.into_iter().skip(first).take(room).collect();
    f.render_widget(Paragraph::new(shown), body);
    // (What a narrow window cuts off is the least of it.)
    let foot_text = if max > 0 {
        format!(
            " {}, ↑↓ PgUp PgDn scroll · Esc closes · the mouse selects to copy",
            rows_shown(first, room, total)
        )
    } else {
        " Esc closes · the mouse selects to copy".to_owned()
    };
    f.render_widget(
        Paragraph::new(Line::styled(foot_text, Style::new().fg(MUTED))),
        foot,
    );
    max
}

/// Which rows of a longer text are in view: "3-24 of 60".
fn rows_shown(first: usize, room: usize, total: usize) -> String {
    format!("{}-{} of {total}", first + 1, (first + room).min(total))
}

fn draw_order(f: &mut Frame, area: Rect, o: &OrderEditor, hits: &mut Hits) {
    let width = area.width.min(78);
    let inner_w = usize::from(width.saturating_sub(2));
    let muted = Style::new().fg(MUTED);
    // Every row with the middleware it stands for, so a click meets the one
    // that is drawn under it.
    let mut rows: Vec<(Line, Option<usize>)> = Vec::new();
    let text = |rows: &mut Vec<(Line<'static>, Option<usize>)>, line: Line<'static>| {
        let words: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        let broken = wrap::rows(&line, inner_w, wrap::hang(&words));
        rows.extend(broken.into_iter().map(|l| (l, None)));
    };
    text(
        &mut rows,
        Line::styled(
            " Access checks can be moved; the rest keep their order.",
            muted,
        ),
    );
    let mut at = 0;
    for (k, row) in o.rows.iter().enumerate() {
        let st = if k == o.at {
            at = rows.len();
            brand::selected()
        } else if row.on {
            Style::new()
        } else {
            muted
        };
        let mark = if row.on { "[x]" } else { "[ ]" };
        let kind = if row.access { "access" } else { "fixed " };
        let line = Line::styled(format!(" {mark} {kind}  {}", row.kind.name()), st);
        rows.push((line, Some(k)));
    }
    rows.push((Line::raw(""), None));
    // What is wrong with the order stands right below it: on a usual
    // terminal it is in view while a middleware moves.
    let (wrong, steps): (Vec<_>, Vec<_>) = order_preview(&o.document, &o.route, &o.rows)
        .into_iter()
        .partition(|l| l.starts_with('!'));
    for l in wrong {
        let line = Line::styled(format!(" {}", sanitize(&l)), Style::new().fg(BAD));
        text(&mut rows, line);
    }
    if !steps.is_empty() {
        text(&mut rows, Line::styled(" Runs in this order", muted));
    }
    for l in steps {
        text(&mut rows, Line::raw(format!(" {}", sanitize(&l))));
    }
    let height = u16::try_from(rows.len() + 4).unwrap_or(u16::MAX);
    let r = centered(area, width, height);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let inner = r.inner(ratatui::layout::Margin::new(1, 1));
    let [top, keys, bottom] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    // Less room than rows: the selected one stays in view until the rest is
    // scrolled to.
    let (total, room) = (rows.len(), usize::from(top.height));
    let max = total.saturating_sub(room);
    let first = o
        .scroll
        .map_or_else(|| window(at, total, room), |s| s.min(max));
    hits.text_max = Some(max);
    hits.order_first = first;
    let shown: Vec<Line> = (top.y..)
        .zip(rows.into_iter().skip(first).take(room))
        .map(|(y, (line, item))| {
            if let Some(k) = item {
                hits.clicks
                    .push((Rect::new(top.x, y, top.width, 1), Click::Item(k)));
            }
            line
        })
        .collect();
    f.render_widget(
        Block::bordered()
            .title(format!(" Middleware order: {} ", sanitize(&o.route)))
            .border_style(brand::focus()),
        r,
    );
    f.render_widget(Paragraph::new(shown), top);
    let all = " ↑↓ select · Shift+↑↓ or K/J move · Space or click twice on/off";
    let hint = if max > 0 {
        let shown = rows_shown(first, room, total);
        format!(" {shown}, PgUp PgDn scroll · K/J move · Space on/off")
    } else if input::width(all) <= usize::from(keys.width) {
        all.to_owned()
    } else {
        " ↑↓ select · K/J move · Space or click twice on/off".to_owned()
    };
    f.render_widget(Paragraph::new(Line::styled(hint, muted)), keys);
    let line = buttons(
        hits,
        bottom,
        &[
            ("Preview  Enter", KeyCode::Enter, true),
            ("Cancel  Esc", KeyCode::Esc, false),
        ],
    );
    f.render_widget(Paragraph::new(line), bottom);
}

/// What an empty screen means and what to do about it.
fn empty_hint(screen: Screen) -> &'static str {
    match screen {
        Screen::Routes => "No sites yet. a adds a domain; n creates a route by hand.",
        Screen::Upstreams => "No upstreams yet. n creates one: targets, balancing, health checks.",
        Screen::Certificates => {
            "No certificates. i imports a PEM pair; ACME certificates appear here once a route serves HTTPS with automatic TLS."
        }
        Screen::Middleware => {
            "No routes to carry middlewares yet: create one on Routes (2, then n)."
        }
        Screen::History => "No configuration versions yet.",
        Screen::Diagnostics => "Doctor has nothing to report. r runs it again.",
        Screen::Containers => "The gateway's Docker provider sees no containers.",
        Screen::Traffic => "No traffic counted yet: send a request to a route and it shows here.",
        Screen::Topology => "No listeners or routes yet.",
        Screen::Nodes => "No further gateway nodes. i invites a remote one.",
        Screen::Sites => "No static sites yet. c creates one, then u uploads a release.",
        Screen::Security => "No audit entries yet.",
        Screen::Inspector | Screen::Overview | Screen::Settings | Screen::Cache => {
            "Nothing to show."
        }
    }
}

/// The actions menu of the screen in front, next to nothing in particular:
/// centred, as a short list of what its keys do.
fn draw_menu(
    f: &mut Frame,
    area: Rect,
    screen: Screen,
    items: &[keys::Key],
    sel: usize,
    hits: &mut Hits,
) {
    let h = u16::try_from(items.len() + 3).unwrap_or(u16::MAX);
    let r = centered(area, 48, h);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let inner = r.inner(ratatui::layout::Margin::new(1, 1));
    let mut lines = Vec::new();
    for (k, (key, _, what)) in items.iter().enumerate() {
        let st = if k == sel {
            brand::selected()
        } else {
            Style::new().fg(brand::FG)
        };
        let text = format!(" {what}");
        let pad =
            usize::from(inner.width).saturating_sub(input::width(&text) + input::width(key) + 1);
        lines.push(Line::from(vec![
            Span::styled(format!("{text}{}", " ".repeat(pad)), st),
            Span::styled(format!("{key} "), st.fg(MUTED)),
        ]));
        let y = inner.y + u16::try_from(k).unwrap_or(0);
        if y < inner.bottom() {
            hits.clicks
                .push((Rect::new(inner.x, y, inner.width, 1), Click::Item(k)));
        }
    }
    lines.push(Line::styled(
        " Enter or the key runs it · Esc closes",
        Style::new().fg(MUTED),
    ));
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(format!(" {} actions ", screen.title()))
                .border_style(brand::focus()),
        ),
        r,
    );
}

/// Every key of the screen in front, then the keys that work everywhere.
/// Draws the keys from line `scroll` on; returns how far the list can
/// scroll at this size.
fn draw_help(f: &mut Frame, area: Rect, screen: Screen, scroll: usize) -> usize {
    let mine = keys::on(screen);
    let row = |(k, _, what): &keys::Key| {
        Line::from(vec![
            Span::styled(
                format!(" {k:<16}"),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::raw(what.to_string()),
        ])
    };
    let mut lines: Vec<Line> = Vec::new();
    if !mine.is_empty() {
        lines.push(Line::styled(
            format!(" {}", screen.title()),
            Style::new().fg(brand::BRAND_INK),
        ));
        lines.extend(mine.iter().map(row));
        lines.push(Line::raw(""));
    }
    lines.push(Line::styled(
        " Everywhere",
        Style::new().fg(brand::BRAND_INK),
    ));
    lines.extend(keys::EVERYWHERE.iter().map(row));
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        " Forms: Tab/↑↓ field · ←→ cursor or choice · typing replaces a selected value",
        Style::new().fg(MUTED),
    ));
    lines.push(Line::styled(
        " Ctrl-W Ctrl-U Ctrl-K cut · Ctrl-O folder · Enter preview · Esc cancel",
        Style::new().fg(MUTED),
    ));
    // What a key does goes on below itself.
    let width = usize::from(centered(area, 72, 1).width.saturating_sub(2));
    let text = |l: &Line| {
        l.spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect::<String>()
    };
    let lines: Vec<Line> = lines
        .iter()
        .flat_map(|l| wrap::rows(l, width, wrap::hang(&text(l))))
        .collect();
    let total = lines.len();
    let h = u16::try_from(total + 2).unwrap_or(u16::MAX);
    let r = centered(area, 72, h);
    brand::paint(f, r);
    let room = usize::from(r.height.saturating_sub(2)).max(1);
    let max = total.saturating_sub(room);
    let first = scroll.min(max);
    let title = if max > 0 {
        format!(
            " Keys {}-{} of {} · ↑↓ PgUp PgDn scroll · Esc closes ",
            first + 1,
            (first + room).min(total),
            total
        )
    } else {
        " Keys · Esc or a click closes ".to_owned()
    };
    f.render_widget(
        Paragraph::new(lines)
            .scroll((u16::try_from(first).unwrap_or(u16::MAX), 0))
            .block(Block::bordered().title(title).border_style(brand::focus())),
        r,
    );
    max
}

fn draw_confirm(f: &mut Frame, area: Rect, c: &Confirm, apply: bool, hits: &mut Hits) {
    let width = area.width.min(100);
    let cols = usize::from(width.saturating_sub(2));
    // A question too long for the border is repeated below it.
    let mut title = Line::raw(format!(" {} ", c.title));
    let mut lines = Vec::new();
    if title.width() > cols {
        title = wrap::cut(title, cols);
        lines.push(Line::raw(c.title.clone()));
        lines.push(Line::raw(""));
    }
    lines.extend(c.lines.iter().map(|l| {
        let st = if l.starts_with("! ") {
            Style::new().fg(WARN)
        } else {
            Style::new()
        };
        Line::styled(sanitize_all(l), st)
    }));
    if !c.lines.is_empty() && !c.changes.is_empty() {
        lines.push(Line::raw(""));
    }
    lines.extend(c.changes.iter().map(DiffLine::line));
    // As rows of this window: what is applied can be read here, or the
    // preview says how much of it is left out.
    let rows: Vec<Line> = lines.iter().flat_map(|l| wrap::rows(l, cols, 2)).collect();
    let total = rows.len();
    // As tall as the preview needs, up to the screen.
    let h = u16::try_from(total + 4)
        .unwrap_or(u16::MAX)
        .clamp(9, area.height.saturating_sub(2).max(9));
    let r = centered(area, width, h);
    brand::paint(f, r);
    hits.modal = Some(r);
    hits.clicks.clear();
    let inner = r.inner(ratatui::layout::Margin::new(1, 1));
    let [top, note, bottom] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    let room = usize::from(top.height);
    let max = total.saturating_sub(room);
    hits.text_max = Some(max);
    let first = c.scroll.min(max);
    let edits = matches!(c.pending, Pending::Edit(_));
    let foot = if max > 0 {
        let answers = if edits {
            "y edits · Esc or n drops it"
        } else {
            "y applies · Esc cancels"
        };
        let shown = rows_shown(first, room, total);
        let foot = |keys: &str| format!(" {shown}, {keys} scroll · {answers}");
        // In a narrow window the answers are what has to stay.
        Some(foot("↑↓ PgUp PgDn"))
            .filter(|long| input::width(long) <= usize::from(note.width))
            .unwrap_or_else(|| foot("↑↓"))
    } else if edits {
        " y edits · Esc or n drops it · Tab and Enter choose".to_owned()
    } else {
        " y applies · Esc or n cancels · Tab and Enter choose".to_owned()
    };
    let shown: Vec<Line> = rows.into_iter().skip(first).take(room).collect();
    f.render_widget(
        Block::bordered()
            .title(title)
            .border_style(Style::new().fg(WARN)),
        r,
    );
    f.render_widget(Paragraph::new(shown), top);
    f.render_widget(Paragraph::new(foot).style(Style::new().fg(MUTED)), note);
    // The focused button is the filled one; a mark keeps it apparent
    // without colour.
    let mark = |on: bool| if on { "▸" } else { " " };
    let yes = format!(
        "{} {}  y",
        mark(apply),
        if edits { "Edit" } else { "Apply" }
    );
    let no = format!("{} Cancel  Esc", mark(!apply));
    let line = buttons(
        hits,
        bottom,
        &[
            (&yes, KeyCode::Char('y'), apply),
            (&no, KeyCode::Esc, !apply),
        ],
    );
    f.render_widget(Paragraph::new(line), bottom);
}

fn message(e: ClientError) -> String {
    match e.status() {
        Some(401) => "the API token was refused (unknown, expired or revoked)".into(),
        Some(403) => format!("not allowed with this token: {e}"),
        Some(409) => format!("{e}; the configuration changed meanwhile, refresh and try again"),
        _ => e.to_string(),
    }
}

async fn fetch(c: &Client, x: &Source) -> Result<Value, String> {
    let r = if x.post {
        c.ok(Method::POST, x.path, Some(&json!({}))).await
    } else {
        c.ok(Method::GET, x.path, None).await
    };
    r.map_err(message)
}

/// The preview of rolling back to `version`: what would change against the
/// running document.
async fn rollback_preview_job(c: &Client, version: i64) -> Done {
    let r = async {
        let cur = c.ok(Method::GET, "/api/v1/config", None).await?;
        let target = c
            .ok(
                Method::GET,
                &format!("/api/v1/config/versions/{version}"),
                None,
            )
            .await?;
        Ok::<_, ClientError>((
            cur["version"].as_i64(),
            diff(&cur["document"], &target["document"]),
        ))
    }
    .await;
    let title = format!("Roll back to version {version}?");
    let pending = Pending::Rollback { version };
    match r {
        Ok((base, changes)) => Done::Preview {
            title,
            pending,
            base,
            changes: Ok(changes),
            notes: Vec::new(),
        },
        Err(e) => Done::Preview {
            title,
            pending,
            base: None,
            changes: Err(message(e)),
            notes: Vec::new(),
        },
    }
}

/// The version to undo to: the newest applied one older than the running
/// one, from `GET /config/versions`.
fn undo_target(v: &Value) -> Option<i64> {
    let current = v["current"].as_i64()?;
    arr(&v["versions"])
        .filter(|x| x["applied"] != false && x["error"].is_null())
        .filter_map(|x| x["id"].as_i64())
        .filter(|id| *id < current)
        .max()
}

async fn work(c: &Client, j: Job) -> Done {
    match j {
        Job::Fetch(s, g) => {
            let r = match s.sources() {
                [one] => fetch(c, one).await,
                many => {
                    let mut parts = Vec::with_capacity(many.len());
                    for x in many {
                        parts.push((x.key, fetch(c, x).await));
                    }
                    combine(parts)
                }
            };
            Done::Fetched(s, g, r)
        }
        Job::Me => Done::Me(
            c.ok(Method::GET, "/api/v1/auth/me", None)
                .await
                .map_err(message),
        ),
        Job::PreviewUndo => {
            let r = async {
                let v = c.ok(Method::GET, "/api/v1/config/versions", None).await?;
                Ok::<_, ClientError>(undo_target(&v))
            }
            .await;
            match r {
                Ok(Some(version)) => rollback_preview_job(c, version).await,
                Ok(None) => Done::Preview {
                    title: "Undo the last change?".into(),
                    pending: Pending::Rollback { version: 0 },
                    base: None,
                    changes: Err("there is no earlier applied version to go back to".into()),
                    notes: Vec::new(),
                },
                Err(e) => Done::Preview {
                    title: "Undo the last change?".into(),
                    pending: Pending::Rollback { version: 0 },
                    base: None,
                    changes: Err(message(e)),
                    notes: Vec::new(),
                },
            }
        }
        Job::PreviewRollback(version) => rollback_preview_job(c, version).await,
        Job::Rollback { version, base } => Done::Changed(
            c.ok(
                Method::POST,
                &format!("/api/v1/config/versions/{version}/rollback"),
                Some(&json!({"base": base})),
            )
            .await
            .map_err(message),
        ),
        Job::PreviewServe {
            title,
            base,
            old,
            new,
            note,
            said,
        } => {
            let mut done = validated_preview(c, title, base, &old, new, note).await;
            if let Done::Preview { notes, .. } = &mut done {
                notes.splice(0..0, said);
            }
            done
        }
        Job::PreviewChange {
            title,
            base,
            old,
            new,
            note,
        } => validated_preview(c, title, base, &old, new, note).await,
        Job::PlanDomain(r) => {
            let domain = r["domain"].as_str().unwrap_or("").to_owned();
            let (title, note) = if r["redirect_to"].is_string() {
                (
                    format!("Redirect domain {}?", sanitize(&domain)),
                    format!("terminal: domain {domain} redirects"),
                )
            } else {
                (
                    format!("Add domain {}?", sanitize(&domain)),
                    format!("terminal: domain {domain}"),
                )
            };
            plan_preview(c, "/api/v1/domains/plan", &r, title, note).await
        }
        Job::PlanApp(r) => {
            let route = r["route"].as_str().unwrap_or("").to_owned();
            let app = r["app"].as_str().unwrap_or("").to_owned();
            let title = format!("Set up route {} as {}?", sanitize(&route), sanitize(&app));
            let note = format!("terminal: app {app} on {route}");
            plan_preview(c, "/api/v1/presets/plan", &r, title, note).await
        }
        Job::PlanImport(f) => {
            let title = format!("Serve the imported certificate {}?", sanitize(&f.name));
            let note = format!("terminal: import certificate {}", f.name);
            let files = read_pem(&f.cert_file).and_then(|c| Ok((c, read_pem(&f.key_file)?)));
            match files {
                Ok((cert, key)) => {
                    let mut body = json!({"name": f.name, "cert_pem": cert.as_str(),
                                          "key_pem": key.as_str(), "default": f.default});
                    if let Some(h) = &f.hosts {
                        body["hosts"] = json!(h);
                    }
                    let d =
                        plan_preview(c, "/api/v1/certificates/import", &body, title, note).await;
                    // The body held the key: overwrite it before it is freed.
                    if let Some(Value::String(k)) = body.get_mut("key_pem") {
                        zeroize::Zeroize::zeroize(k);
                    }
                    d
                }
                Err(e) => Done::Said(Err(e)),
            }
        }
        Job::PlanSet { name, routes } => {
            let title = format!(
                "Apply set {} to {}?",
                sanitize(&name),
                sanitize(&routes.join(", "))
            );
            let note = format!("terminal: set {name} on {}", routes.join(", "));
            plan_preview(
                c,
                &format!("/api/v1/middleware-sets/{name}/plan"),
                &json!({"routes": routes}),
                title,
                note,
            )
            .await
        }
        Job::DoctorPreview { base, id, subject } => Done::Ask(
            c.ok(
                Method::POST,
                "/api/v1/doctor/preview",
                Some(&json!({"base": base, "id": id, "subject": subject})),
            )
            .await
            .map_err(message)
            .and_then(|a| doctor_confirm(base, &id, &subject, &a)),
        ),
        Job::SyncNodes => Done::Said(
            c.ok(Method::POST, "/api/v1/nodes/sync", None)
                .await
                .map(|a| sync_summary(&a))
                .map_err(message),
        ),
        Job::Inspect(req, g) => Done::Fetched(
            Screen::Inspector,
            g,
            c.ok(Method::POST, "/api/v1/inspect", Some(&req))
                .await
                .map_err(message),
        ),
        Job::Call {
            method,
            path,
            body,
            done,
        } => Done::Said(
            c.ok(method, &path, body.as_ref())
                .await
                .map(|_| done)
                .map_err(message),
        ),
        Job::Renew(name) => Done::Said(
            c.ok(
                Method::POST,
                &format!("/api/v1/certificates/{name}/renew"),
                None,
            )
            .await
            .map(|_| {
                format!(
                    "renewal of {} queued; the state updates on the next refresh",
                    sanitize(&name)
                )
            })
            .map_err(message),
        ),
        Job::Apply {
            document,
            base,
            note,
        } => Done::Changed(
            c.ok(
                Method::PUT,
                "/api/v1/config",
                Some(&json!({"document": document, "base": base, "note": note})),
            )
            .await
            .map_err(message),
        ),
        Job::Config(then) => Done::Config(
            then,
            c.ok(Method::GET, "/api/v1/config", None)
                .await
                .map(|v| (v["version"].as_i64(), v["document"].clone()))
                .map_err(message),
        ),
        Job::Browse { generation, at } => {
            let path = match &at {
                None => "/api/v1/browse/roots".to_owned(),
                Some((root, rel)) => build::browse_path(*root, rel),
            };
            Done::Browse {
                generation,
                roots: at.is_none(),
                answer: c.ok(Method::GET, &path, None).await.map_err(message),
            }
        }
        Job::Labels(body) => Done::Show(
            c.ok(Method::POST, "/api/v1/containers/labels", Some(&body))
                .await
                .map(|a| Viewer {
                    title: format!(
                        "Labels for {} (copy them; nothing was applied)",
                        list(&body["hosts"])
                    ),
                    lines: build::labels_view(&a),
                    scroll: 0,
                })
                .map_err(message),
        ),
        Job::Plan {
            path,
            body,
            title,
            note,
        } => plan_preview(c, &path, &body, title, note).await,
        Job::BasicAuth {
            route,
            fields,
            password,
            base,
            old,
        } => {
            let mut body = json!({"password": password.0.as_str()});
            let r = c
                .ok(Method::POST, "/api/v1/config/basic-auth-hash", Some(&body))
                .await;
            // The body held the password: overwrite it before it is freed.
            if let Some(Value::String(p)) = body.get_mut("password") {
                zeroize::Zeroize::zeroize(p);
            }
            drop(password);
            let user = fields.first().map_or("", |(_, v)| v.trim()).to_owned();
            match r.map_err(message).and_then(|a| {
                let hash = a["hash"].as_str().ok_or("the API gave no hash")?;
                build::with_middleware(&old, &route, MwKind::BasicAuth, &fields, Some(hash))
            }) {
                Ok(new) => {
                    validated_preview(
                        c,
                        format!(
                            "Basic auth for {} on route {}?",
                            sanitize(&user),
                            sanitize(&route)
                        ),
                        base,
                        &old,
                        new,
                        format!("terminal: basic auth user {user} on route {route}"),
                    )
                    .await
                }
                Err(e) => Done::Said(Err(e)),
            }
        }
        Job::Migrate(m) => {
            let text =
                build::read_regular(&m.file, ployrix_gateway_admin::migrate::MAX_TEXT as u64)
                    .and_then(|b| {
                        String::from_utf8(b)
                            .map_err(|_| "the configuration file is not UTF-8 text".into())
                    });
            match text {
                Ok(text) => {
                    let mut body = json!({"source": m.source, "text": text});
                    if let Some(t) = &m.tenant {
                        body["tenant"] = json!(t);
                    }
                    if let Some(acme) = &m.acme {
                        body["acme"] = acme.clone();
                    }
                    let name = m
                        .file
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    plan_preview(
                        c,
                        "/api/v1/migrate/plan",
                        &body,
                        format!("Import {} from {}?", m.source, sanitize(&name)),
                        format!("terminal: import from {} ({name})", m.source),
                    )
                    .await
                }
                Err(e) => Done::Said(Err(e)),
            }
        }
        Job::Upload { site, path } => {
            let max = ployrix_gateway_admin::sites::MAX_ARCHIVE;
            let r = async {
                build::archive_check(&path)?;
                let bytes = build::read_regular(&path, max)?;
                let a = c
                    .call_typed(
                        Method::POST,
                        &format!("/api/v1/sites/{}/releases", build::segment(&site)),
                        Some(bytes),
                        "application/octet-stream",
                        Duration::from_secs(600),
                    )
                    .await
                    .map_err(message)?;
                let v = a.json().unwrap_or(Value::Null);
                if !a.status.is_success() {
                    let why = v["error"].as_str().unwrap_or("the upload was refused");
                    return Err(match a.status.as_u16() {
                        401 | 403 => format!("not allowed with this token: {}", sanitize(why)),
                        _ => format!("upload refused: {}", sanitize(why)),
                    });
                }
                Ok(build::upload_summary(&site, &v))
            }
            .await;
            Done::Said(r)
        }
        Job::Invite { body, panel } => Done::Show(
            c.ok(Method::POST, "/api/v1/nodes/invites", Some(&body))
                .await
                .map(|mut a| {
                    let lines = build::invite_view(&a, &panel);
                    // The code lives on in the viewer only, wiped when it closes.
                    if let Some(Value::String(code)) = a.get_mut("code") {
                        zeroize::Zeroize::zeroize(code);
                    }
                    Viewer {
                        title: format!(
                            "Invite for node {} (shown once)",
                            sanitize(body["name"].as_str().unwrap_or_default())
                        ),
                        lines,
                        scroll: 0,
                    }
                })
                .map_err(message),
        ),
    }
}

/// What the panel warns of in a valid document `new`, as lines: first what
/// is new in it, then what it warns of in `old` too. Each names its route:
/// nobody sees a route's number, and a route added before it changes that.
fn warnings(answer: &Value, old: &Value, new: &Value) -> (Vec<String>, Vec<String>) {
    let line = |doc: &Value, path: &str, message: &str| {
        let named = path.split_once('[').and_then(|(list, rest)| {
            let i: usize = rest.split_once(']')?.0.parse().ok()?;
            let what = match list {
                "routes" => "route",
                "tcp_routes" => "TCP route",
                "udp_routes" => "UDP route",
                "upstreams" => "upstream",
                _ => return None,
            };
            Some(format!("{what} {}", doc[list][i]["id"].as_str()?))
        });
        let at = named.unwrap_or_else(|| path.to_owned());
        format!("! {}: {}", sanitize(&at), sanitize_all(message))
    };
    // (One that this build cannot read, from a newer panel, has none here.)
    let before: std::collections::HashSet<String> = serde_json::from_value(old.clone())
        .map(|d: GatewayConfig| d.warnings())
        .unwrap_or_default()
        .iter()
        .map(|w| line(old, &w.path, &w.message))
        .collect();
    arr(&answer["warnings"])
        .filter_map(|w| Some(line(new, w["path"].as_str()?, w["message"].as_str()?)))
        .partition(|w| !before.contains(w))
}

/// Validates `new` through the API (the same check the panel uses) and
/// diffs it against `old`; nothing is applied until `y` in the preview.
async fn validated_preview(
    c: &Client,
    title: String,
    base: Option<i64>,
    old: &Value,
    new: Value,
    note: String,
) -> Done {
    let (mut notes, mut before) = (Vec::new(), Vec::new());
    let changes = match c
        .ok(Method::POST, "/api/v1/config/validate", Some(&new))
        .await
    {
        Ok(v) if v["valid"].as_bool() == Some(true) => {
            (notes, before) = warnings(&v, old, &new);
            Ok(diff(old, &new))
        }
        Ok(v) => Err(format!(
            "not valid: {}",
            sanitize(
                v["error"]
                    .as_str()
                    .unwrap_or("the configuration is not valid")
            )
        )),
        Err(e) => Err(message(e)),
    };
    let preview = Done::Preview {
        title,
        pending: Pending::Apply {
            document: new,
            note,
        },
        base,
        changes,
        notes,
    };
    if before.is_empty() {
        return preview;
    }
    Done::Warned(before, Box::new(preview))
}

fn opening(site: Option<Site>, preview: Done) -> Done {
    match site {
        Some(site) => Done::Opens(site, Box::new(preview)),
        None => preview,
    }
}

/// Asks a planning endpoint for a document and turns its answer into the
/// preview the operator confirms; nothing is applied here.
async fn plan_preview(c: &Client, path: &str, body: &Value, title: String, note: String) -> Done {
    {
        {
            match c.ok(Method::POST, path, Some(body)).await {
                Ok(p) => {
                    let changes = if p["valid"].as_bool() == Some(true) {
                        Ok(arr(&p["changes"])
                            .map(|x| Change {
                                path: sanitize(x["path"].as_str().unwrap_or("")),
                                op: match x["op"].as_str() {
                                    Some("added") => "added",
                                    Some("removed") => "removed",
                                    _ => "changed",
                                },
                                old: x.get("old").cloned(),
                                new: x.get("new").cloned(),
                            })
                            .collect())
                    } else {
                        Err(format!(
                            "not valid: {}",
                            sanitize(p["error"].as_str().unwrap_or("the result is not valid"))
                        ))
                    };
                    let preview = Done::Preview {
                        title,
                        pending: Pending::Apply {
                            document: p["document"].clone(),
                            note,
                        },
                        base: p["version"].as_i64(),
                        changes,
                        notes: (p["refused"].as_str())
                            .map(|why| {
                                sanitize_all(&format!("this account may not apply it: {why}"))
                            })
                            .into_iter()
                            .chain(
                                arr(&p["notes"])
                                    .chain(arr(&p["warnings"]))
                                    .filter_map(Value::as_str)
                                    .map(sanitize_all),
                            )
                            .chain(build::report_lines(&p["report"]))
                            .collect(),
                    };
                    opening(Site::of(&p), preview)
                }
                Err(e) => Done::Preview {
                    title,
                    pending: Pending::Apply {
                        document: Value::Null,
                        note,
                    },
                    base: None,
                    changes: Err(message(e)),
                    notes: Vec::new(),
                },
            }
        }
    }
}

const USAGE: &str = "\
ployrix-gateway manage [--url <url>] [--token-file <path>] [--ca-file <path>]

Terminal management center. The API token comes from --token-file,
$PLOYRIX_GATEWAY_TOKEN_FILE or $PLOYRIX_GATEWAY_TOKEN, never from arguments.
PLOYRIX_GATEWAY_THEME=light draws on a light ground (the default is dark).
NO_COLOR turns colour off.
? shows every key; M turns the mouse off to select text.";

/// Entry point; returns the exit status.
pub fn main(args: &[String]) -> u8 {
    let (mut url, mut token_file, mut ca_file) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = match a.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return 0;
            }
            "--url" | "--token-file" | "--ca-file" => match it.next() {
                Some(v) => v.clone(),
                None => {
                    eprintln!("{a} needs a value\n\n{USAGE}");
                    return 2;
                }
            },
            other => {
                eprintln!("{}\n\n{USAGE}", unknown_option(other));
                return 2;
            }
        };
        match a.as_str() {
            "--url" => url = Some(v),
            "--token-file" => token_file = Some(std::path::PathBuf::from(v)),
            _ => ca_file = Some(std::path::PathBuf::from(v)),
        }
    }
    let target = match Target::resolve(url.as_deref(), token_file.as_deref(), ca_file, &|k| {
        std::env::var(k).ok()
    }) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let client = match Client::new(&target) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    match run(client, target.url.clone()) {
        // A signal ends it with the shell's status for that signal.
        Ok(()) => STOP_CODE.load(std::sync::atomic::Ordering::SeqCst),
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Set when SIGTERM, SIGINT or SIGHUP arrives; the draw loop sees it within
/// one poll interval and leaves through the normal path, which restores
/// the terminal. A second signal restores the terminal from the signal
/// thread and exits, in case the loop cannot. Nothing can restore the
/// terminal after SIGKILL or a crash that skips unwinding; `reset` does.
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The exit status the signal that set `STOP` asks for (128 + its number).
static STOP_CODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(unix)]
fn watch_signals() -> Result<(), String> {
    use std::sync::atomic::Ordering;
    use tokio::signal::unix::{SignalKind, signal};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|e| e.to_string())?;
    // Registered here, before the terminal enters raw mode, so the default
    // "terminate at once" action is already replaced.
    let mut sigs = rt
        .block_on(async {
            Ok::<_, std::io::Error>([
                (signal(SignalKind::terminate())?, 143u8),
                (signal(SignalKind::interrupt())?, 130),
                (signal(SignalKind::hangup())?, 129),
            ])
        })
        .map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("manage-signals".into())
        .spawn(move || {
            rt.block_on(async move {
                let mut seen = 0;
                loop {
                    let [(a, ca), (b, cb), (c, cc)] = &mut sigs;
                    let code = tokio::select! {
                        _ = a.recv() => *ca,
                        _ = b.recv() => *cb,
                        _ = c.recv() => *cc,
                    };
                    // An interrupt while `$EDITOR` runs is the editor's
                    // (vi uses Ctrl-C), not a request to quit.
                    if code == 130 && editor::EDITING.load(Ordering::SeqCst) {
                        continue;
                    }
                    seen += 1;
                    STOP_CODE.store(code, Ordering::SeqCst);
                    STOP.store(true, Ordering::SeqCst);
                    if code == 129 {
                        // The terminal is gone. Should the program be inside
                        // a read of it just then, which never returns, it
                        // ends here.
                        std::thread::spawn(|| {
                            std::thread::sleep(Duration::from_secs(3));
                            editor::remove_open_dirs();
                            std::process::exit(129);
                        });
                    }
                    if seen > 1 {
                        // `exit` runs no destructors: the editor's private
                        // folder (the document being edited) goes first.
                        editor::remove_open_dirs();
                        restore_terminal();
                        std::process::exit(i32::from(code));
                    }
                }
            });
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(unix))]
fn watch_signals() -> Result<(), String> {
    Ok(())
}

/// Turns mouse reporting on or off; a failure only costs the mouse.
pub(crate) fn mouse_capture(on: bool) {
    let r = if on {
        crossterm::execute!(std::io::stdout(), crossterm::event::EnableMouseCapture)
    } else {
        crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture)
    };
    drop(r);
}

/// Turns bracketed paste on or off. While it is on, the terminal hands
/// pasted text over as one paste event instead of as the keys it would
/// take to type it, so a paste can be told from typing ([`App::paste`]).
/// A terminal that does not know the mode ignores this.
pub(crate) fn bracketed_paste(on: bool) {
    let r = if on {
        crossterm::execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste)
    } else {
        crossterm::execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste)
    };
    drop(r);
}

/// Gives the terminal back: mouse reporting and bracketed paste off, then
/// ratatui's restore.
pub(crate) fn restore_terminal() {
    mouse_capture(false);
    bracketed_paste(false);
    ratatui::restore();
}

fn run(client: Client, label: String) -> Result<(), String> {
    watch_signals()?;
    let (jobs_tx, jobs_rx) = mpsc::sync_channel::<Job>(8);
    let (done_tx, done_rx) = mpsc::sync_channel::<Done>(8);
    // The live traffic reader: a thread of its own (a stream never ends,
    // so it cannot share the worker), open only while Traffic is in front.
    let mail = std::sync::Arc::new(live::Mailbox::default());
    let live_tx = live::spawn(client.clone(), mail.clone())?;
    // The worker owns the runtime and ends when the app drops its sender.
    // It is not joined on exit: a request in progress may take up to the
    // client timeout, and quitting must not wait for it.
    std::thread::Builder::new()
        .name("manage-api".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            while let Ok(j) = jobs_rx.recv() {
                let d = rt.block_on(work(&client, j));
                if done_tx.send(d).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| e.to_string())?;
    let mut app = App::new(label, jobs_tx);
    app.live = Some(live_tx);
    app.watching = true;
    app.send(Job::Me);
    // `ratatui::init` also restores the terminal from a panic hook; the
    // hook in front of it gives the mouse back and ends bracketed paste
    // first.
    brand::detect_depth();
    let mut terminal = ratatui::init();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        mouse_capture(false);
        bracketed_paste(false);
        previous(info);
    }));
    bracketed_paste(true);
    let mut captured = false;
    // Drawn when something changed (a key, the mouse, a resize, an answer
    // of the panel, a live reading) and once a second for the clocks the
    // screens show; ratatui then sends only the cells that differ.
    let mut dirty = true;
    let mut drawn = Instant::now();
    let result = (|| -> Result<(), String> {
        loop {
            if app.wants_mouse() != captured {
                captured = app.wants_mouse();
                mouse_capture(captured);
            }
            app.tick(Instant::now());
            while let Ok(d) = done_rx.try_recv() {
                app.done(d);
                dirty = true;
            }
            let msgs = mail.drain();
            if !msgs.is_empty() {
                app.live_msgs(msgs);
                dirty = true;
            }
            if let Some(req) = app.edit.take() {
                let name = match &req.scope {
                    Scope::Whole => "gateway-config.json",
                    Scope::Route(_) => "route.json",
                    Scope::Upstream(_) => "upstream.json",
                    Scope::Middlewares(_) => "middlewares.json",
                };
                let r = editor::edit(&req.text, name, &mut terminal);
                // The editor got the terminal without the mouse and
                // without bracketed paste.
                captured = false;
                bracketed_paste(true);
                app.edited(req, r);
                dirty = true;
            }
            if dirty || drawn.elapsed() >= Duration::from_secs(1) {
                terminal.draw(|f| app.draw(f)).map_err(|e| e.to_string())?;
                dirty = false;
                drawn = Instant::now();
            }
            if STOP.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
            // Short waits while the panel is answering, long ones when
            // idle: an answer is drawn within 20 ms, and an idle screen
            // wakes four times a second.
            let wait = if app.outstanding > 0 { 20 } else { 250 };
            if terminal_input::poll(Duration::from_millis(wait)).map_err(|e| e.to_string())? {
                // Everything already queued is handled before the next
                // frame (a paste, a burst of wheel turns, a drag).
                loop {
                    let quit = match terminal_input::read().map_err(|e| e.to_string())? {
                        Event::Key(k) => app.key(k),
                        // Mouse moves without a button change nothing.
                        Event::Mouse(m) if m.kind == MouseEventKind::Moved => false,
                        Event::Mouse(m) => app.mouse_event(m),
                        Event::Paste(text) => {
                            app.paste(&text);
                            false
                        }
                        _ => false,
                    };
                    dirty = true;
                    if quit {
                        return Ok(());
                    }
                    if !terminal_input::poll(Duration::ZERO).map_err(|e| e.to_string())? {
                        break;
                    }
                }
            }
        }
    })();
    restore_terminal();
    drop(app);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificate_count_includes_issued_acme_certificates() {
        let acme_only = serde_json::json!({"certificates": 0, "acme": [
            {"name": "a", "state": "valid"}, {"name": "b", "state": "valid"},
            {"name": "c", "state": "pending"}]});
        assert_eq!(
            certificate_summary(&acme_only).as_deref(),
            Some("2 · 2 managed (ACME), 1 not issued yet")
        );
        let files_only = serde_json::json!({"certificates": 3, "acme": []});
        assert_eq!(certificate_summary(&files_only).as_deref(), Some("3"));
        let both =
            serde_json::json!({"certificates": 1, "acme": [{"name": "a", "state": "valid"}]});
        assert_eq!(
            certificate_summary(&both).as_deref(),
            Some("2 · 1 from files, 1 managed (ACME)")
        );
        assert_eq!(certificate_summary(&serde_json::json!({})), None);
    }

    fn app() -> (App, mpsc::Receiver<Job>) {
        let (tx, rx) = mpsc::sync_channel(8);
        (App::new("http://127.0.0.1:9443".into(), tx), rx)
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn pasted_text_never_acts_as_the_keys_of_a_screen() {
        let (mut a, jobs) = app();
        while jobs.try_recv().is_ok() {}
        let (screen, mouse, status) = (a.screen, a.mouse, a.status.clone());
        // Typed, each of these does something; pasted, none does.
        assert!(!a.key(key(KeyCode::Char('?'))) && a.help);
        a.help = false;
        for text in [
            "q", "?", "/", ":", "M", "2", "d\ny\n", "Z", "R", "E", "r", "\u{1b}", "n",
        ] {
            a.paste(text);
            assert_eq!(a.screen, screen, "{text:?}");
            assert_eq!(a.mouse, mouse, "{text:?}");
            assert_eq!(a.status, status, "{text:?}");
            assert!(!a.help && !a.filtering, "{text:?}");
            assert!(a.palette.is_none() && a.form.is_none(), "{text:?}");
            assert!(a.confirm.is_none() && a.edit.is_none(), "{text:?}");
            assert!(
                jobs.try_recv().is_err(),
                "{text:?}: nothing is asked of the API"
            );
        }
        // Over an overlay that takes single keys, a paste is dropped too:
        // it neither closes the help nor answers a question.
        a.help = true;
        a.paste("y");
        assert!(a.help);
    }

    #[test]
    fn pasted_text_goes_into_the_text_being_typed_and_nowhere_else() {
        // The filter: the text is added; a line break does not end it.
        let (mut a, _jobs) = app();
        a.key(key(KeyCode::Char('/')));
        a.paste("blog\r\nq\u{1b}[31m");
        assert!(a.filtering);
        assert_eq!(a.filter, "blogq[31m");

        // The command palette: added to the query, nothing is run.
        let (mut a, _jobs) = app();
        a.key(key(KeyCode::Char(':')));
        a.paste("insp\n");
        assert_eq!(a.palette.as_ref().map(|(q, _)| q.as_str()), Some("insp"));

        // A form: into the field in front, without sending the form or
        // moving to another field.
        let (mut a, jobs) = app();
        a.open_inspect_form();
        while jobs.try_recv().is_ok() {}
        a.paste("example.com\n/admin\t");
        let f = a.form.as_ref().expect("the form stays open");
        assert_eq!(f.at, 0);
        assert_eq!(f.fields[0].1, "example.com/admin");
        assert!(jobs.try_recv().is_err(), "the form was not sent");
        // Nothing in it that could be typed: a selected value stays.
        let f = a.form.as_mut().expect("form");
        f.focus(0);
        a.paste("\r\n\t");
        let f = a.form.as_ref().expect("form");
        assert_eq!(f.fields[0].1, "example.com/admin");
        assert!(f.all_selected());
    }

    #[test]
    fn a_list_as_long_as_the_configuration_takes_is_sent_whole() {
        // 256 ranges and 256 names, none of them short.
        let ranges: Vec<String> = (0..256)
            .map(|i| format!("2001:db8:1234:5678:9abc:def0:{i:x}:0/112"))
            .collect();
        let hosts: Vec<String> = (0..256)
            .map(|i| format!("s{i}.{}.example", ["a-long-label"; 5].join(".")))
            .collect();
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "ip_allowlist");
        a.key(key(KeyCode::Enter));
        a.paste(&ranges.join(", "));
        // The end of it is in view, where the cursor is.
        let text = screen_text(&a, 80, 24);
        assert!(text.contains(&ranges[255]), "{text}");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, .. }) = rx.try_recv() else {
            panic!("a preview: {}", a.status)
        };
        assert_eq!(
            new["routes"][0]["middlewares"]["ip_allowlist"],
            json!(ranges)
        );
        a.key(key(KeyCode::Char('n')));
        set_field(&mut a, 0, "new");
        a.key(key(KeyCode::Tab));
        a.paste(&hosts.join(", "));
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, .. }) = rx.try_recv() else {
            panic!("a preview: {}", a.status)
        };
        assert_eq!(new["routes"][1]["hosts"], json!(hosts));
    }

    #[test]
    fn a_text_that_does_not_fit_is_refused_and_never_cut() {
        let (mut a, _rx) = routes_loaded();
        a.key(key(KeyCode::Char('e')));
        a.key(key(KeyCode::Tab));
        let hosts = |a: &App| a.form.as_ref().expect("the form").fields[1].1.clone();
        let says = |a: &App| in_the_window(a, 80, 40).contains("takes at most 65536 characters");
        // Neither cut nor put in place of what is there.
        a.paste(&"x".repeat(100_000));
        assert_eq!(hosts(&a), "a.example");
        assert!(a.form.as_ref().expect("the form").all_selected());
        assert!(says(&a), "{}", screen_text(&a, 80, 40));
        // What fits is taken, and the note goes.
        a.paste("b.example");
        assert_eq!(hosts(&a), "b.example");
        assert!(!says(&a), "{}", screen_text(&a, 80, 40));
        // A field that is full says so to a key too, until the next one.
        set_field(&mut a, 1, &"x".repeat(65_536));
        a.key(key(KeyCode::End));
        a.key(key(KeyCode::Char('y')));
        assert_eq!(hosts(&a).len(), 65_536);
        assert!(says(&a), "{}", screen_text(&a, 80, 40));
        a.key(key(KeyCode::Backspace));
        assert_eq!(hosts(&a).len(), 65_535);
        assert!(!says(&a), "{}", screen_text(&a, 80, 40));
        // A password cut short would be another one.
        let f = a.form.as_mut().expect("the form");
        f.secret = Some((1, Secret::default()));
        a.paste(&"s3cret".repeat(20));
        let text = in_the_window(&a, 80, 40);
        assert!(text.contains("takes at most 100 characters"), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
        let f = a.form.as_ref().expect("the form");
        assert!(f.secret.as_ref().is_some_and(|(_, p)| p.0.is_empty()));
    }

    #[test]
    fn only_the_screen_in_front_is_polled_and_not_twice_at_once() {
        let (mut a, rx) = app();
        let t = Instant::now();
        a.tick(t);
        a.tick(t);
        assert!(matches!(rx.try_recv(), Ok(Job::Fetch(Screen::Overview, 0))));
        assert!(rx.try_recv().is_err(), "second tick while in flight");
        a.done(Done::Fetched(Screen::Overview, 0, Ok(json!({}))));
        a.tick(Instant::now());
        assert!(rx.try_recv().is_err(), "fresh data is not fetched again");
        a.key(key(KeyCode::Char('2')));
        a.tick(Instant::now());
        assert!(matches!(rx.try_recv(), Ok(Job::Fetch(Screen::Routes, 0))));
    }

    #[test]
    fn an_answer_to_a_request_made_before_a_change_is_dropped() {
        let (mut a, _rx) = app();
        a.tick(Instant::now());
        a.invalidate(Screen::Overview);
        a.done(Done::Fetched(
            Screen::Overview,
            0,
            Ok(json!({"version": "old"})),
        ));
        assert!(matches!(a.data[0], Data::Empty));
    }

    #[test]
    fn a_failed_refresh_keeps_the_last_good_data_marked_stale() {
        let (mut a, _rx) = app();
        a.done(Done::Fetched(
            Screen::Overview,
            0,
            Ok(json!({"version": "1"})),
        ));
        assert_eq!(a.stale_note(Instant::now()), "");
        a.done(Done::Fetched(Screen::Overview, 0, Err("down".into())));
        assert!(matches!(a.data[0], Data::Ready(_)));
        assert!(a.status.contains("down"));
        assert!(a.stale_note(Instant::now()).contains("STALE"));
        a.done(Done::Fetched(
            Screen::Overview,
            0,
            Ok(json!({"version": "2"})),
        ));
        assert_eq!(a.stale_note(Instant::now()), "");
    }

    #[test]
    fn a_full_queue_does_not_leave_a_screen_waiting_forever() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut a = App::new("x".into(), tx);
        a.key(key(KeyCode::Char('/')));
        a.key(key(KeyCode::Esc));
        a.send(Job::Fetch(Screen::Routes, 0));
        a.tick(Instant::now());
        assert!(!a.in_flight[0]);
        rx.try_recv().unwrap();
        a.tick(Instant::now());
        assert!(a.in_flight[0]);
    }

    #[test]
    fn routes_rows_and_filter() {
        let v = json!({"document": {"routes": [
            {"id": "web", "hosts": ["example.com"], "path_prefix": "/", "action": {"type": "proxy", "upstream": "app"}},
            {"id": "api", "hosts": ["api.example.com"], "action": {"type": "redirect"}}
        ]}});
        let r = rows(Screen::Routes, &v);
        assert_eq!(r.rows[0], vec!["web", "example.com", "/", "proxy → app"]);
        assert_eq!(filtered(&r.rows, "API redirect").len(), 1);
        assert_eq!(filtered(&r.rows, "").len(), 2);
    }

    #[test]
    fn untrusted_text_is_sanitized_in_cells() {
        let v = json!([{"name": "x\u{1b}[2J", "source": "acme", "hosts": ["a"],
                         "acme_state": "failing", "last_error": "bad\nline"}]);
        let r = rows(Screen::Certificates, &v);
        assert!(!r.rows[0].join("").contains('\u{1b}'));
        assert!(!r.rows[0].join("").contains('\n'));
    }

    fn rollback_preview() -> Done {
        Done::Preview {
            title: "Roll back to version 2?".into(),
            pending: Pending::Rollback { version: 2 },
            base: Some(3),
            changes: Ok(vec![]),
            notes: Vec::new(),
        }
    }

    #[test]
    fn rollback_needs_a_preview_and_an_explicit_yes() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('8')));
        assert_eq!(a.screen, Screen::History);
        a.done(Done::Fetched(
            Screen::History,
            0,
            Ok(json!({"current": 3, "versions": [{"id": 3}, {"id": 2}]})),
        ));
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('R')));
        assert!(matches!(rx.try_recv(), Ok(Job::PreviewRollback(2))));
        a.done(rollback_preview());
        assert!(a.confirm.is_some());
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none());
        assert!(rx.try_recv().is_err(), "cancel sends nothing");
        a.done(rollback_preview());
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Rollback {
                version: 2,
                base: Some(3)
            })
        ));
    }

    #[test]
    fn undo_goes_back_to_the_last_applied_version_after_a_yes() {
        let v = json!({"current": 7, "versions": [
            {"id": 8, "applied": false, "error": "refused"},
            {"id": 7, "applied": true, "error": null},
            {"id": 6, "applied": false, "error": "refused"},
            {"id": 5, "applied": true, "error": null},
            {"id": 4, "applied": true, "error": null}]});
        assert_eq!(undo_target(&v), Some(5), "skips the refused one");
        assert_eq!(
            undo_target(&json!({"current": 1, "versions": [{"id": 1, "applied": true}]})),
            None
        );
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        a.key(key(KeyCode::Char('Z')));
        assert!(matches!(rx.try_recv(), Ok(Job::PreviewUndo)));
        a.done(rollback_preview());
        assert!(a.confirm.is_some(), "a preview first");
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Rollback {
                version: 2,
                base: Some(3)
            })
        ));
        // Nothing to undo: a message, no confirmation.
        a.done(Done::Preview {
            title: "Undo the last change?".into(),
            pending: Pending::Rollback { version: 0 },
            base: None,
            changes: Err("there is no earlier applied version to go back to".into()),
            notes: Vec::new(),
        });
        assert!(a.confirm.is_none());
        assert!(a.status.contains("no earlier"));
    }

    #[test]
    fn overview_charts_rates_from_status_readings() {
        let status = |two: u64, five: u64| {
            json!({"upstreams": [{"id": "a", "targets": [
                {"address": "x", "healthy": true,
                 "responses": {"2xx": two, "4xx": 0, "5xx": five}}]}]})
        };
        let (mut a, _rx) = app();
        let t = Instant::now();
        a.record_rates(&status(0, 0), t);
        assert!(a.rates.is_empty(), "one reading is no rate yet");
        a.record_rates(&status(30, 0), t + Duration::from_secs(3));
        a.record_rates(&status(60, 6), t + Duration::from_secs(6));
        assert_eq!(
            a.rates.iter().copied().collect::<Vec<_>>(),
            [(10.0, 0.0), (12.0, 2.0)]
        );
        // A restart (counters went down) starts over without a point.
        a.record_rates(&status(5, 0), t + Duration::from_secs(9));
        assert_eq!(a.rates.len(), 2);
        assert_eq!(spark([0.0, 5.0, 10.0].into_iter()), "▁▅█");
        assert_eq!(spark([0.0, 0.0].into_iter()), "▁▁");
        a.data[0] = Data::Ready(status(5, 0));
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30)).unwrap();
        term.draw(|f| a.draw(f)).unwrap();
        let shown: String = term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(shown.contains("Responses/s"), "{shown}");
        assert!(shown.contains("12.0") && shown.contains("2.0"));
    }

    fn sample_document() -> Value {
        json!({
            "listeners": [{"name": "web"}],
            "upstreams": [{"id": "app"}, {"id": "api"}],
            "routes": [
                {"id": "site", "tenant": "t1", "listeners": ["web"], "hosts": ["a.example"],
                 "path_prefix": "/", "middlewares": {"compress": true},
                 "action": {"type": "forward", "upstream": "app",
                            "rewrite": {"type": "replace", "path": "/x"}}},
                {"id": "old", "tenant": "t1", "listeners": ["web"], "hosts": ["b.example"],
                 "action": {"type": "redirect_https", "status": 308}}
            ]
        })
    }

    #[test]
    fn a_route_edit_keeps_what_the_form_does_not_show() {
        let doc = sample_document();
        let mut f = route_form(&doc, Some("site")).unwrap();
        assert_eq!(f[1].1, "a.example");
        assert_eq!(f[3].1, "app");
        f[1].1 = "a.example, www.a.example".into();
        f[3].1 = "api".into();
        let new = with_route(&doc, Some("site"), &f).unwrap();
        let r = &new["routes"][0];
        assert_eq!(r["hosts"], json!(["a.example", "www.a.example"]));
        assert_eq!(r["action"]["upstream"], "api");
        assert_eq!(r["action"]["rewrite"]["path"], "/x", "rewrite kept");
        assert_eq!(r["middlewares"]["compress"], true, "middlewares kept");
        // A redirect route with an empty upstream keeps its action.
        let f = route_form(&doc, Some("old")).unwrap();
        assert_eq!(f[3].1, "");
        let new = with_route(&doc, Some("old"), &f).unwrap();
        assert_eq!(new["routes"][1]["action"]["type"], "redirect_https");
    }

    #[test]
    fn a_new_route_needs_an_id_an_upstream_and_a_free_id() {
        let doc = sample_document();
        let mut f = route_form(&doc, None).unwrap();
        assert_eq!(f[4].1, "t1", "tenant from the first route");
        assert_eq!(f[5].1, "web");
        assert!(with_route(&doc, None, &f).unwrap_err().contains("ID"));
        f[0].1 = "site".into();
        assert!(with_route(&doc, None, &f).unwrap_err().contains("exists"));
        f[0].1 = "shop".into();
        f[1].1 = "shop.example".into();
        f[3].1 = String::new();
        assert!(with_route(&doc, None, &f).unwrap_err().contains("upstream"));
        f[3].1 = "app".into();
        let new = with_route(&doc, None, &f).unwrap();
        assert_eq!(new["routes"].as_array().unwrap().len(), 3);
        assert_eq!(
            new["routes"][2],
            json!({"id": "shop", "hosts": ["shop.example"], "path_prefix": "/",
                   "action": {"type": "forward", "upstream": "app"},
                   "tenant": "t1", "listeners": ["web"]})
        );
        // Renaming onto another route's id is refused.
        let mut f = route_form(&doc, Some("site")).unwrap();
        f[0].1 = "old".into();
        assert!(with_route(&doc, Some("site"), &f).is_err());
        assert!(without_route(&doc, "nope").is_err());
        assert_eq!(
            without_route(&doc, "old").unwrap()["routes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    fn order_document() -> Value {
        json!({
            "listeners": [{"name": "web"}],
            "upstreams": [{"id": "app"}],
            "routes": [
                {"id": "site", "tenant": "t1", "listeners": ["web"], "hosts": ["a.example"],
                 "middlewares": {"ip_allowlist": ["10.0.0.0/8"], "compress": true,
                                 "redirect": {"to": "https://b.example"},
                                 "rate_limit": {"average": 5, "burst": 5, "period_seconds": 1}},
                 "action": {"type": "forward", "upstream": "app"}},
                {"id": "old", "tenant": "t1", "listeners": ["web"], "hosts": ["b.example"],
                 "action": {"type": "redirect_https", "status": 308}}
            ]
        })
    }

    #[test]
    fn the_order_editor_moves_access_checks_only_and_switches_middlewares() {
        let doc = order_document();
        let mut rows = order_rows(&doc, "site").expect("rows");
        let names: Vec<&str> = rows.iter().map(|r| r.kind.name()).collect();
        assert_eq!(
            names,
            ["ip_allowlist", "rate_limit", "redirect", "compress"]
        );
        assert!(
            order_rows(&doc, "old").is_err(),
            "redirect_https runs no middleware"
        );
        // The redirect moves to the top; compress, a fixed stage, never moves.
        assert_eq!(move_row(&mut rows, 2, -1), 1);
        assert_eq!(move_row(&mut rows, 1, -1), 0);
        assert_eq!(move_row(&mut rows, 0, -1), 0);
        assert_eq!(move_row(&mut rows, 3, -1), 3, "fixed rows stay");
        assert_eq!(
            move_row(&mut rows, 2, 1),
            2,
            "access rows stay above fixed ones"
        );
        rows[3].on = false;
        let new = with_order_rows(&doc, "site", &rows).expect("document");
        let m = &new["routes"][0]["middlewares"];
        assert_eq!(
            m["order"],
            json!(["redirect", "ip_allowlist", "rate_limit"])
        );
        assert_eq!(m["disabled"], json!(["compress"]));
        assert_eq!(m["compress"], true, "settings are kept");
        let preview = order_preview(&doc, "site", &rows).join("\n");
        assert!(
            preview.contains("access              redirect › ip_allowlist › rate_limit"),
            "{preview}"
        );
        assert!(preview.contains("(compress off)"), "{preview}");
        assert!(
            preview.contains("! redirect runs before ip_allowlist"),
            "{preview}"
        );
        // Back to the gateway's order: nothing is written.
        let fresh = order_rows(&new, "site").expect("rows");
        let mut back = fresh.clone();
        back.sort_by_key(|r| (!r.access, r.kind));
        for r in &mut back {
            r.on = true;
        }
        let plain = with_order_rows(&new, "site", &back).expect("document");
        assert!(plain["routes"][0]["middlewares"].get("order").is_none());
        assert!(plain["routes"][0]["middlewares"].get("disabled").is_none());
    }

    #[test]
    fn the_order_editor_is_driven_by_keys_and_previews_before_applying() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        a.done(Done::Fetched(
            Screen::Routes,
            0,
            Ok(json!({"version": 3, "document": order_document()})),
        ));
        a.key(key(KeyCode::Char('o')));
        assert!(a.order.is_some(), "o opens the editor");
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Down));
        a.key(KeyCode::Char('K').into());
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char(' ')));
        assert!(
            !a.key(key(KeyCode::Char('q'))),
            "q does not quit the editor"
        );
        a.key(key(KeyCode::Enter));
        assert!(a.order.is_none());
        let Ok(Job::PreviewChange { base, new, .. }) = rx.try_recv() else {
            panic!("a preview job")
        };
        assert_eq!(base, Some(3));
        let m = &new["routes"][0]["middlewares"];
        assert_eq!(
            m["order"],
            json!(["ip_allowlist", "redirect", "rate_limit"])
        );
        assert_eq!(m["disabled"], json!(["compress"]));
        // Esc leaves everything as it was.
        a.key(key(KeyCode::Char('o')));
        a.key(key(KeyCode::Esc));
        assert!(a.order.is_none() && rx.try_recv().is_err());
    }

    #[test]
    fn a_changed_order_is_kept_until_it_is_applied() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        let doc = order_document();
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 3, "document": doc}),
        );
        a.key(key(KeyCode::Char('o')));
        a.key(KeyCode::Char('J').into());
        let rows = |a: &App| a.order.as_ref().map(|o| o.rows.clone());
        let moved = rows(&a);
        assert_ne!(moved, order_rows(&doc, "site").ok());
        // Esc on its preview, a refusal and a full queue lead back to it.
        a.key(key(KeyCode::Enter));
        a.done(preview_of("Change?", Ok(Vec::new())));
        assert!(a.order.is_none());
        a.key(key(KeyCode::Esc));
        assert_eq!(rows(&a), moved);
        a.key(key(KeyCode::Enter));
        a.done(preview_of("Change?", Err("not valid: no".into())));
        assert_eq!(rows(&a), moved);
        let shown = screen_text(&a, 80, 24);
        assert!(shown.contains("not valid: no"), "{shown}");
        while a.send(Job::Me) {}
        a.key(key(KeyCode::Enter));
        assert_eq!(rows(&a), moved);
        assert!(a.status.contains("busy"), "{}", a.status);
        // n drops it.
        drain(&rx);
        a.asked.clear();
        a.key(key(KeyCode::Enter));
        a.done(preview_of("Change?", Ok(Vec::new())));
        a.key(key(KeyCode::Char('n')));
        assert!(a.order.is_none() && a.confirm.is_none());
    }

    #[test]
    fn enter_edits_the_selected_route_like_e() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 7, "document": sample_document()}),
        );
        a.key(key(KeyCode::Enter));
        let form = a.form.as_ref().expect("Enter opens the edit form");
        assert_eq!(form.fields[0].1, "site");
    }

    #[test]
    fn question_mark_shows_the_keys_and_any_key_closes_them() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        assert!(!a.key(key(KeyCode::Char('?'))));
        assert!(a.help);
        // The closing key does nothing else: q does not quit here.
        assert!(!a.key(key(KeyCode::Char('q'))));
        assert!(!a.help);
        assert_eq!(a.screen, Screen::Routes);
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 40)).unwrap();
        a.help = true;
        t.draw(|f| a.draw(f)).unwrap();
        let text: String = t
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("Everywhere"), "{text}");
        assert!(text.contains("order its middlewares"), "{text}");
    }

    #[test]
    fn paging_keys_move_by_pages_and_to_the_ends_and_screens_keep_their_row() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        let routes: Vec<Value> = (0..25)
            .map(|i| {
                json!({"id": format!("r{i}"), "hosts": [format!("h{i}.example")],
                            "action": {"type": "forward", "upstream": "app"}})
            })
            .collect();
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 1, "document": {"routes": routes}}),
        );
        a.key(key(KeyCode::PageDown));
        assert_eq!(a.selected, PAGE);
        a.key(key(KeyCode::End));
        assert_eq!(a.selected, 24);
        a.key(key(KeyCode::PageDown));
        assert_eq!(a.selected, 24, "stops at the last row");
        a.key(key(KeyCode::Char('g')));
        assert_eq!(a.selected, 0);
        a.key(key(KeyCode::Char('G')));
        a.key(key(KeyCode::Up));
        assert_eq!(a.selected, 23);
        // Leave and come back: the row is still selected.
        a.key(key(KeyCode::Char('3')));
        assert_eq!(a.selected, 0);
        a.key(key(KeyCode::Char('2')));
        assert_eq!(a.selected, 23);
    }

    #[test]
    fn every_cell_is_painted_so_the_terminal_theme_cannot_hide_text() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 7, "document": sample_document()}),
        );
        let check = |a: &App, what: &str| {
            for (w, h) in [(140, 40), (80, 24), (60, 20)] {
                let mut t =
                    ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
                t.draw(|f| a.draw(f)).unwrap();
                for c in t.backend().buffer().content() {
                    assert_ne!(
                        c.bg,
                        ratatui::style::Color::Reset,
                        "{what} {w}x{h}: unpainted {c:?}"
                    );
                    assert_ne!(
                        c.fg,
                        ratatui::style::Color::Reset,
                        "{what} {w}x{h}: unpainted {c:?}"
                    );
                }
            }
        };
        check(&a, "routes");
        a.help = true;
        check(&a, "help");
        a.help = false;
        a.key(key(KeyCode::Char('e')));
        assert!(a.form.is_some());
        check(&a, "form");
        a.key(key(KeyCode::Esc));
        a.key(key(KeyCode::Char(':')));
        check(&a, "palette");
    }

    fn click(a: &mut App, column: u16, row: u16) {
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column,
            row,
            modifiers: KeyModifiers::NONE,
        });
    }

    #[test]
    fn the_mouse_picks_screens_and_rows_and_the_wheel_scrolls() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        let routes: Vec<Value> = (0..12)
            .map(|i| {
                json!({"id": format!("r{i}"), "hosts": [format!("h{i}.example")],
                            "action": {"type": "forward", "upstream": "app"}})
            })
            .collect();
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 1, "document": {"routes": routes}}),
        );
        // Find the sidebar entry and a row on screen, line by line.
        let lines: Vec<String> = {
            let mut t =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
            t.draw(|f| a.draw(f)).unwrap();
            let b = t.backend().buffer().clone();
            (0..40)
                .map(|y| (0..120).map(|x| b[(x, y)].symbol().to_string()).collect())
                .collect()
        };
        let up = lines
            .iter()
            .position(|l| l.contains("3 Upstreams"))
            .unwrap();
        let r5 = lines.iter().position(|l| l.contains("h5.example")).unwrap();
        let x = u16::try_from(lines[r5].find("h5.example").unwrap()).unwrap();
        // A row: selected; the same row again: Enter (the edit form).
        click(&mut a, x, u16::try_from(r5).unwrap());
        assert_eq!(a.selected, 5);
        click(&mut a, x, u16::try_from(r5).unwrap());
        assert!(a.form.is_some(), "a second click edits the row");
        a.key(key(KeyCode::Esc));
        // The wheel.
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: x,
            row: 10,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(a.selected, 5 + WHEEL);
        // The sidebar.
        click(&mut a, 3, u16::try_from(up).unwrap());
        assert_eq!(a.screen, Screen::Upstreams);
        // A click outside anything does nothing.
        click(&mut a, 119, 39);
        assert_eq!(a.screen, Screen::Upstreams);
    }

    #[test]
    fn the_mouse_closes_help_and_steps_aside_for_text_and_m() {
        let (mut a, _rx) = app();
        a.help = true;
        click(&mut a, 1, 1);
        assert!(!a.help);
        assert!(a.wants_mouse());
        a.key(key(KeyCode::Char('M')));
        assert!(!a.wants_mouse(), "M turns it off");
        a.key(key(KeyCode::Char('M')));
        assert!(a.wants_mouse());
        a.viewer = Some(Viewer {
            title: "invite".into(),
            lines: vec!["code".into()],
            scroll: 0,
        });
        assert!(
            !a.wants_mouse(),
            "text shown to be copied keeps the mouse off"
        );
    }

    #[test]
    fn a_preview_shows_each_change_in_colour_with_its_values_and_scrolls() {
        let (mut a, _rx) = app();
        let changes = vec![
            Change {
                path: "/routes/api/path_prefix".into(),
                op: "changed",
                old: Some(json!("/v1")),
                new: Some(json!("/v2")),
            },
            Change {
                path: "/routes/new".into(),
                op: "added",
                old: None,
                new: Some(json!({"id": "new"})),
            },
            Change {
                path: "/routes/old".into(),
                op: "removed",
                old: Some(json!({"id": "old"})),
                new: None,
            },
        ];
        a.done(Done::Preview {
            title: "Apply?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: "t".into(),
            },
            base: Some(1),
            changes: Ok(changes),
            notes: vec![],
        });
        let c = a.confirm.as_ref().expect("preview");
        assert_eq!(c.changes.len(), 3);
        let l = c.changes[0].line();
        let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(text, "~ /routes/api/path_prefix  /v1 → /v2");
        assert_eq!(l.spans[0].style.fg, Some(WARN));
        assert_eq!(c.changes[1].line().spans[0].style.fg, Some(OK));
        assert_eq!(c.changes[2].line().spans[0].style.fg, Some(BAD));
        // Arrows scroll and keep the dialog; a key that is no answer does
        // nothing; n cancels it.
        a.key(key(KeyCode::Down));
        assert_eq!(a.confirm.as_ref().map(|c| c.scroll), Some(1));
        a.key(key(KeyCode::Char('x')));
        assert!(a.confirm.is_some(), "x is not an answer");
        later(&mut a);
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none());
    }

    #[test]
    fn rows_sort_by_keys_and_header_clicks_and_keep_the_selection() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('2')));
        let routes: Vec<Value> = ["b", "c", "a"]
            .iter()
            .map(|i| {
                json!({"id": i, "hosts": [format!("{i}.example")],
                            "action": {"type": "forward", "upstream": "app"}})
            })
            .collect();
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 1, "document": {"routes": routes}}),
        );
        let ids = |a: &App| -> Vec<String> {
            let r = a.rows().unwrap();
            a.shown(&r.rows).iter().map(|x| x[0].clone()).collect()
        };
        assert_eq!(ids(&a), ["b", "c", "a"]);
        a.key(key(KeyCode::Down)); // "c"
        a.key(key(KeyCode::Char('>')));
        assert_eq!(ids(&a), ["a", "b", "c"]);
        assert_eq!(a.selected, 2, "c stays selected");
        a.key(key(KeyCode::Char('S')));
        assert_eq!(ids(&a), ["c", "b", "a"]);
        a.key(key(KeyCode::Char('<')));
        assert_eq!(
            ids(&a),
            ["b", "c", "a"],
            "left of the first column: own order"
        );
        // A click on the ID header sorts; a second click flips it.
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
        let (r, _) = a.hits.borrow().head[0];
        click(&mut a, r.x, r.y);
        assert_eq!(ids(&a), ["a", "b", "c"]);
        t.draw(|f| a.draw(f)).unwrap();
        let shown: String = t
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(shown.contains("ID▲"), "the sorted header shows its arrow");
        click(&mut a, r.x, r.y);
        assert_eq!(ids(&a), ["c", "b", "a"]);
    }

    #[test]
    fn narrower_terminals_get_a_rail_then_a_bar_and_clicks_still_work() {
        assert_eq!(Nav::for_width(140), Nav::Full);
        assert_eq!(Nav::for_width(80), Nav::Compact);
        assert_eq!(Nav::for_width(70), Nav::Rail);
        assert_eq!(Nav::for_width(50), Nav::Bar);
        let (mut a, _rx) = app();
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(70, 24)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
        let b = t.backend().buffer().clone();
        let line = |y: u16| -> String { (0..70).map(|x| b[(x, y)].symbol().to_string()).collect() };
        // The rail: " 2 R" on its own line, five cells wide, the rest main.
        let y = (0..24)
            .find(|y| line(*y).starts_with(" 2 R "))
            .expect("rail entry");
        assert!(!line(y).contains("Routes"), "{}", line(y));
        click(&mut a, 1, y);
        assert_eq!(a.screen, Screen::Routes);
    }

    #[test]
    fn badges_count_problems_and_are_read_in_the_background_one_at_a_time() {
        let (mut a, rx) = app();
        a.watching = true;
        let t = Instant::now();
        a.tick(t);
        assert!(matches!(rx.try_recv(), Ok(Job::Fetch(Screen::Overview, 0))));
        assert!(rx.try_recv().is_err(), "nothing else at start");
        a.done(Done::Fetched(Screen::Overview, 0, Ok(json!({}))));
        // After the gap: one badge screen (besides the screen in front,
        // due again), then the next after another gap.
        let background = |rx: &mpsc::Receiver<Job>| -> Vec<Screen> {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter_map(|j| match j {
                    Job::Fetch(s, _) if s != Screen::Overview => Some(s),
                    _ => None,
                })
                .collect()
        };
        a.tick(t + WATCH_GAP);
        assert_eq!(background(&rx), [Screen::Upstreams]);
        a.tick(t + WATCH_GAP * 2);
        assert_eq!(background(&rx), [Screen::Certificates]);
        // An unreachable node makes a red badge; other screens have none.
        assert_eq!(a.badge(Screen::Nodes), None);
        a.done(Done::Fetched(Screen::Nodes, 0, Ok(nodes_answer())));
        assert_eq!(a.badge(Screen::Nodes), Some((1, BAD)));
        assert_eq!(a.badge(Screen::Routes), None, "no badge on other screens");
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30)).unwrap();
        term.draw(|f| a.draw(f)).unwrap();
        let shown: String = term
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(shown.contains("Nodes ●1"), "the sidebar shows it");
    }

    #[test]
    fn an_empty_screen_says_what_to_do() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char('4')));
        fetched(&mut a, Screen::Certificates, json!([]));
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 30)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
        let text: String = t
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("i imports a PEM pair"), "{text}");
        assert!(text.contains("? keys · q quit"), "{text}");
    }

    #[test]
    fn route_edit_goes_through_validation_preview_and_base() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        a.done(Done::Fetched(
            Screen::Routes,
            0,
            Ok(json!({"version": 7, "document": sample_document()})),
        ));
        a.key(key(KeyCode::Char('e')));
        let form = a.form.as_ref().expect("form open");
        assert_eq!(form.fields[0].1, "site");
        // Edit the hosts field: entered with Tab its value is selected,
        // End keeps it and goes to its end.
        a.key(key(KeyCode::Tab));
        a.key(key(KeyCode::End));
        for ch in ", www.a.example".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        assert!(
            !a.key(key(KeyCode::Char('q'))),
            "q types into the form, it does not quit"
        );
        a.key(key(KeyCode::Backspace));
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_none());
        let Ok(Job::PreviewChange { base, new, .. }) = rx.try_recv() else {
            panic!("a preview job")
        };
        assert_eq!(base, Some(7), "the version the form started from");
        assert_eq!(
            new["routes"][0]["hosts"],
            json!(["a.example", "www.a.example"])
        );
        // The API's verdict decides; an invalid document is not offered.
        a.done(Done::Preview {
            title: "Change route site?".into(),
            pending: Pending::Apply {
                document: new.clone(),
                note: "n".into(),
            },
            base,
            changes: Err("not valid: routes[0]: bad".into()),
            notes: Vec::new(),
        });
        assert!(a.confirm.is_none());
        assert!(a.status.contains("not valid"));
        // Sent again from the form, which came back.
        a.key(key(KeyCode::Enter));
        assert!(matches!(rx.try_recv(), Ok(Job::PreviewChange { .. })));
        a.done(Done::Preview {
            title: "Change route site?".into(),
            pending: Pending::Apply {
                document: new,
                note: "terminal: edit route site".into(),
            },
            base,
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Apply { base, note, .. }) = rx.try_recv() else {
            panic!("an apply job")
        };
        assert_eq!(base, Some(7));
        assert_eq!(note, "terminal: edit route site");
        // A delete is previewed too.
        a.done(Done::Changed(Ok(json!({"version": 8}))));
        a.done(Done::Fetched(
            Screen::Routes,
            1,
            Ok(json!({"version": 8, "document": sample_document()})),
        ));
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('d')));
        let Ok(Job::PreviewChange { title, new, .. }) = rx.try_recv() else {
            panic!("a delete preview")
        };
        assert!(title.contains("old"), "{title}");
        assert_eq!(new["routes"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_certificate_inventory_reads_its_api_and_states_expiry() {
        assert_eq!(
            Screen::Certificates.sources()[0].path,
            "/api/v1/certificates"
        );
        let now = 1_900_000_000;
        let day = 86_400;
        let cert = |end: u64| json!({"certificate": {"not_after_unix": end, "issuer": "CN=R11"}});
        assert_eq!(certificate_state(&cert(now + 90 * day), now), "ok");
        assert_eq!(certificate_state(&cert(now + 3 * day), now), "expiring");
        assert_eq!(certificate_state(&cert(now - 1), now), "expired");
        let mut p = cert(now + 90 * day);
        p["problem"] = json!("unreadable");
        assert_eq!(certificate_state(&p, now), "problem");
        assert_eq!(
            certificate_state(&json!({"acme_state": "pending"}), now),
            "pending"
        );
        let mut moved = cert(now + 90 * day);
        moved["acme_state"] = json!("reorder_pending");
        assert_eq!(certificate_state(&moved, now), "reorder pending");
        let r = rows(
            Screen::Certificates,
            &json!([{"name": "shop", "source": "file", "hosts": ["shop.example"],
                     "certificate": {"not_after_unix": unix_now() + 30 * day + 60, "issuer": "CN=R11"}}]),
        );
        assert_eq!(r.rows[0][..5], ["shop", "file", "ok", "30", "shop.example"]);
        assert_eq!(r.rows[0][5], "CN=R11");
    }

    #[test]
    fn import_and_renew_go_through_the_api_after_a_confirmation() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('4')));
        assert_eq!(a.screen, Screen::Certificates);
        a.done(Done::Fetched(
            Screen::Certificates,
            0,
            Ok(json!([
                {"name": "auto", "source": "acme", "hosts": ["a.example"], "acme_state": "valid"},
                {"name": "shop", "source": "file", "hosts": ["shop.example"]}
            ])),
        ));
        // Renew: only ACME rows, and only after `y`.
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_some());
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Renew(name)) = rx.try_recv() else {
            panic!("a renew job")
        };
        assert_eq!(name, "auto");
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none());
        assert!(a.status.contains("only ACME"), "{}", a.status);

        // Import: the form takes paths; the worker reads the files.
        a.key(key(KeyCode::Char('i')));
        for (i, text) in [
            "shop",
            "/etc/ssl/shop.pem",
            "/etc/ssl/shop.key",
            "shop.example",
        ]
        .iter()
        .enumerate()
        {
            if i > 0 {
                a.key(key(KeyCode::Down));
            }
            for ch in text.chars() {
                a.key(key(KeyCode::Char(ch)));
            }
        }
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanImport(f)) = rx.try_recv() else {
            panic!("an import job")
        };
        assert_eq!(
            f,
            ImportFiles {
                name: "shop".into(),
                cert_file: "/etc/ssl/shop.pem".into(),
                key_file: "/etc/ssl/shop.key".into(),
                hosts: Some(vec!["shop.example".into()]),
                default: false,
            }
        );
        let mut fields: Vec<(&'static str, String)> =
            IMPORT_FIELDS.iter().map(|l| (*l, String::new())).collect();
        assert!(import_files(&fields).is_err(), "no name");
        fields[0].1 = "x".into();
        fields[1].1 = "relative.pem".into();
        fields[2].1 = "/k".into();
        assert!(import_files(&fields).unwrap_err().contains("absolute"));
    }

    #[test]
    fn the_traffic_screen_shows_rates_from_two_readings_and_never_negative_ones() {
        let (mut a, _rx) = app();
        let reading = |at: u64, total: u64, five: u64| {
            json!({"at_ms": at, "routes": [{"route": "shop", "total": total,
                   "requests": {"2xx": total - five, "5xx": five},
                   "p50_ms": 4.0, "p95_ms": 31.25}]})
        };
        let i = idx(Screen::Traffic);
        a.done(Done::Fetched(
            Screen::Traffic,
            0,
            Ok(reading(1_000, 100, 0)),
        ));
        let Data::Ready(v) = &a.data[i] else {
            panic!("ready")
        };
        let r = rows(Screen::Traffic, v);
        assert_eq!(
            r.rows[0],
            ["shop", "-", "-", "4.0 ms", "31.2 ms", "100", "0"]
        );
        assert!(summary(Screen::Traffic, v)[0].contains("after the next reading"));

        a.done(Done::Fetched(
            Screen::Traffic,
            0,
            Ok(reading(6_000, 150, 5)),
        ));
        let Data::Ready(v) = &a.data[i] else {
            panic!("ready")
        };
        assert!(
            v["previous"]["previous"].is_null(),
            "only one reading is kept"
        );
        assert_eq!(rows(Screen::Traffic, v).rows[0][1..3], ["10.00", "1.00"]);

        // The gateway restarted: counters went down.
        a.done(Done::Fetched(Screen::Traffic, 0, Ok(reading(11_000, 3, 0))));
        let Data::Ready(v) = &a.data[i] else {
            panic!("ready")
        };
        assert_eq!(rows(Screen::Traffic, v).rows[0][1..3], ["-", "-"]);
    }

    #[test]
    fn the_cache_is_purged_after_a_form_and_an_explicit_yes() {
        let (mut a, rx) = app();
        a.go(Screen::Cache);
        a.key(key(KeyCode::Char('p')));
        let f = a.form.as_mut().expect("form");
        assert_eq!(f.kind, FormKind::Purge);
        // Nothing chosen: refused, the form stays open.
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("tenant"), "{}", a.status);
        let f = a.form.as_mut().expect("still open");
        f.fields[0].1 = "shop".into();
        f.fields[2].1 = "https://shop.test/a, https://shop.test/b".into();
        f.fields[4].1 = "yes".into();
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("one of them"), "{}", a.status);
        a.form.as_mut().expect("open").fields[4].1 = "no".into();
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("need the host"), "{}", a.status);
        a.form.as_mut().expect("open").fields[1].1 = "shop.test".into();
        a.key(key(KeyCode::Enter));
        let c = a.confirm.as_ref().expect("confirmation");
        assert_eq!(c.title, "Purge 2 URL(s)?");
        assert!(rx.try_recv().is_err(), "nothing sent before yes");
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Call {
            method, path, body, ..
        }) = rx.try_recv()
        else {
            panic!("a purge call")
        };
        assert_eq!(
            (method, path.as_str()),
            (Method::POST, "/api/v1/cache/purge")
        );
        assert_eq!(
            body,
            Some(json!({"tenant": "shop", "host": "shop.test", "all": false,
                        "urls": ["https://shop.test/a", "https://shop.test/b"],
                        "tags": [], "soft": false}))
        );
        a.done(Done::Said(Ok("purge of 2 URL(s) requested".into())));
        assert_eq!(a.status, "purge of 2 URL(s) requested");
    }

    #[test]
    fn middleware_sets_are_applied_after_a_preview_and_deleted_after_a_yes() {
        let (mut a, rx) = app();
        a.go(Screen::Middleware);
        let _ = rx.try_recv();
        a.key(key(KeyCode::Char('a')));
        assert!(a.status.contains("not loaded"), "{}", a.status);
        a.done(Done::Fetched(
            Screen::Middleware,
            a.generation[idx(Screen::Middleware)],
            Ok(json!({"config": {"document": {"routes": [{"id": "shop", "hosts": ["shop.test"]}]}},
                      "sets": {"sets": [{"name": "gzip", "middlewares": {"compress": true}, "used_by": []}]}})),
        ));
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_ref().expect("form");
        assert_eq!(f.fields[0].1, "gzip");
        assert_eq!(f.fields[1].1, "shop", "prefilled with the selected route");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanSet { name, routes }) = rx.try_recv() else {
            panic!("a plan job")
        };
        assert_eq!((name.as_str(), routes), ("gzip", vec!["shop".to_owned()]));

        a.key(key(KeyCode::Char('x')));
        a.form.as_mut().expect("form").fields[0].1 = "../config".into();
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("set name"), "{}", a.status);
        a.form.as_mut().expect("form").fields[0].1 = "gzip".into();
        a.key(key(KeyCode::Enter));
        assert!(a.confirm.is_some());
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none() && rx.try_recv().is_err(), "cancelled");
        a.key(key(KeyCode::Char('x')));
        a.key(key(KeyCode::Enter));
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Call { method, path, .. }) = rx.try_recv() else {
            panic!("a delete call")
        };
        assert_eq!(
            (method, path.as_str()),
            (Method::DELETE, "/api/v1/middleware-sets/gzip")
        );
    }

    #[test]
    fn a_doctor_fix_is_previewed_with_its_edits_and_applied_with_the_digest() {
        let (mut a, rx) = app();
        a.go(Screen::Diagnostics);
        let _ = rx.try_recv();
        a.done(Done::Fetched(
            Screen::Diagnostics,
            a.generation[idx(Screen::Diagnostics)],
            Ok(json!({"version": 7, "report": {"findings": [
                {"severity": "warning", "id": "CFG-001", "subject": "shop", "title": "t",
                 "auto_fix": false, "fix": "do it by hand"},
                {"severity": "warning", "id": "CFG-002", "subject": "shop", "title": "t",
                 "auto_fix": true, "fix": "x"}]}})),
        ));
        a.key(key(KeyCode::Char('f')));
        assert!(a.status.contains("no automatic fix"), "{}", a.status);
        assert!(rx.try_recv().is_err());
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('f')));
        let Ok(Job::DoctorPreview { base, id, subject }) = rx.try_recv() else {
            panic!("a preview job")
        };
        assert_eq!(
            (base, id.as_str(), subject.as_str()),
            (7, "CFG-002", "shop")
        );
        let hosts: Vec<String> = (0..9).map(|i| format!("s{i}.shop.example")).collect();
        let answer = json!({"digest": "d1", "plan": {"valid": true, "edits": [
            {"finding": "CFG-002", "pointer": "/routes/0/middlewares/compress",
             "before": null, "after": true},
            {"finding": "CFG-002", "pointer": "/routes/0/hosts", "before": [], "after": hosts}]}});
        a.done(Done::Ask(doctor_confirm(7, &id, &subject, &answer)));
        let text = in_the_window(&a, 80, 24);
        assert!(text.contains("\"s8.shop.example\"]"), "{text}");
        let c = a.confirm.as_ref().expect("preview");
        assert!(
            c.lines[0].contains("/routes/0/middlewares/compress: (default) → true"),
            "{:?}",
            c.lines
        );
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Call { path, body, .. }) = rx.try_recv() else {
            panic!("an apply call")
        };
        assert_eq!(path, "/api/v1/doctor/apply");
        assert_eq!(
            body,
            Some(
                json!({"base": 7, "id": "CFG-002", "subject": "shop", "digest": "d1", "confirm": true})
            )
        );
        // A plan that would not validate is never offered.
        let bad = json!({"digest": "d", "plan": {"valid": false, "errors": ["x"], "edits": []}});
        assert!(doctor_confirm(7, "CFG-002", "shop", &bad).is_err());
    }

    #[test]
    fn pem_files_are_read_with_a_size_cap() {
        let dir = std::env::temp_dir().join(format!("pgw-manage-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.pem");
        std::fs::write(&ok, "PEM").unwrap();
        assert_eq!(read_pem(&ok).unwrap().as_str(), "PEM");
        let big = dir.join("big.pem");
        std::fs::write(
            &big,
            vec![b'x'; usize::try_from(MAX_IMPORT_FILE).unwrap() + 1],
        )
        .unwrap();
        assert!(read_pem(&big).unwrap_err().contains("larger than"));
        assert!(read_pem(&dir).unwrap_err().contains("not a regular file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_domain_wizard_builds_the_api_request_and_previews_the_plan() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        a.done(Done::Fetched(
            Screen::Routes,
            0,
            Ok(json!({"version": 3, "document": sample_document()})),
        ));
        a.key(key(KeyCode::Char('a')));
        assert!(a.form.is_some(), "wizard");
        for ch in "example.com".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        // An existing upstream is a choice, none is taken for granted.
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("where it runs"), "{}", a.status);
        // Asked right after the domain: a new address, or one of those.
        for _ in 0..2 {
            a.key(key(KeyCode::Tab));
        }
        a.key(key(KeyCode::Right));
        let fields = &a.form.as_ref().expect("wizard").fields;
        assert_eq!(fields[1].0, df::TARGET);
        assert_eq!(fields[2], (df::UPSTREAM, "app".into()));
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(r)) = rx.try_recv() else {
            panic!("a plan job")
        };
        assert_eq!(
            r,
            json!({"domain": "example.com", "canonical": "auto", "https": true,
                   "redirect_status": 308, "upstream": "app"})
        );
        a.done(Done::Preview {
            title: "Add domain example.com?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: "terminal: domain example.com".into(),
            },
            base: Some(3),
            changes: Ok(vec![]),
            notes: vec!["http(s)://example.com/… → https://www.example.com/… (301)".into()],
        });
        let c = a.confirm.as_ref().expect("preview");
        assert!(c.lines[0].contains("www.example.com"));
        // Local refusals keep the form open.
        let refused = |fields: &[(&'static str, &str)], why: &str| {
            let fields: Vec<_> = fields.iter().map(|(l, v)| (*l, (*v).to_owned())).collect();
            let said = domain_request(&fields).expect_err(why);
            assert!(said.contains(why), "{said}");
        };
        let (domain, app) = ((df::DOMAIN, "example.com"), (df::UPSTREAM, "app"));
        refused(&[(df::TARGET, "3000")], "give the domain");
        refused(&[domain], "where it runs");
        refused(&[domain, app, (df::TARGET, "10.0.0.1:80")], "not both");
        refused(&[domain, app, (df::CANONICAL, "maybe")], "maybe");
        refused(&[domain, app, (df::HTTPS, "maybe")], "yes or no");
        let plain = [domain, app, (df::CANONICAL, "none"), (df::HTTPS, "no")];
        let plain: Vec<_> = plain.iter().map(|(l, v)| (*l, (*v).to_owned())).collect();
        assert_eq!(domain_request(&plain).unwrap()["https"], false);
    }

    #[test]
    fn the_preset_form_plans_the_selected_route_through_the_api() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('2')));
        a.done(Done::Fetched(
            Screen::Routes,
            0,
            Ok(json!({"version": 3, "document": sample_document()})),
        ));
        let route = a.selected_route().expect("a route");
        a.key(key(KeyCode::Char('p')));
        assert!(a.form.as_ref().expect("form").title.contains(&route));
        for ch in "node".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanApp(r)) = rx.try_recv() else {
            panic!("a plan job")
        };
        assert_eq!(r, json!({"route": route, "app": "node"}));
        // Local refusals; the rest is the engine's.
        let mut fields: Vec<(&'static str, String)> =
            APP_FIELDS.iter().map(|l| (*l, String::new())).collect();
        assert!(app_request("r", &fields).unwrap_err().contains("wordpress"));
        fields[0].1 = "WordPress".into();
        fields[1].1 = "/srv/wp".into();
        fields[2].1 = "127.0.0.1:9000".into();
        assert_eq!(
            app_request("r", &fields).unwrap(),
            json!({"route": "r", "app": "wordpress", "root": "/srv/wp", "fpm": "127.0.0.1:9000"})
        );
    }

    #[test]
    fn new_screens_read_their_api_answers() {
        let status = json!({"upstreams": [
            {"id": "app", "targets": [
                {"address": "10.0.0.2:80", "name": "web", "healthy": true,
                 "responses": {"2xx": 5, "4xx": 1, "5xx": 0}},
                {"address": "10.0.0.3:80", "healthy": false,
                 "responses": {"2xx": 0, "4xx": 0, "5xx": 2}}]},
            {"id": "empty", "targets": []}]});
        let r = rows(Screen::Upstreams, &status);
        assert_eq!(r.rows.len(), 3);
        assert_eq!(r.rows[0][1], "web (10.0.0.2:80)");
        assert_eq!(r.rows[1][2], "DOWN");
        assert_eq!(r.rows[2][1], "no target");

        let cfg = json!({"config": {"document": sample_document()},
                         "sets": {"sets": [{"name": "gzip", "middlewares": {"compress": true},
                                            "used_by": ["web"]}]}});
        let r = rows(Screen::Middleware, &cfg);
        assert_eq!(r.rows[0][2], "compress");
        assert_eq!(r.rows[1][2], "-");
        assert_eq!(
            summary(Screen::Middleware, &cfg),
            vec!["set gzip: compress · carried by web"]
        );

        let sec = combine(vec![
            (
                "waf",
                Ok(json!({"module_enabled": true, "managed": false,
                               "routes": {"block": 1, "detect": 0, "off": 2},
                               "sync": {"state": "synced"}})),
            ),
            (
                "audit",
                Err("not allowed with this token: forbidden (HTTP 403)".into()),
            ),
        ])
        .unwrap();
        assert!(rows(Screen::Security, &sec).rows.is_empty());
        let notes = summary(Screen::Security, &sec);
        assert!(notes[0].contains("1 block"), "{notes:?}");
        assert!(notes[1].starts_with("audit: not allowed"), "{notes:?}");
        assert!(combine(vec![("a", Err("x".into())), ("b", Err("y".into()))]).is_err());
        let sec = combine(vec![(
            "posture",
            Ok(json!({"checks": [
                {"id": "PNL-001", "level": "ok", "title": "Panel address uses HTTPS", "detail": "https://a"},
                {"id": "ACC-001", "level": "warning", "title": "Accounts without a second factor", "detail": "b@x.test"}]})),
        )])
        .unwrap();
        assert_eq!(
            summary(Screen::Security, &sec),
            vec![
                "Panel posture: 1 to look at",
                "  warning ACC-001 Accounts without a second factor: b@x.test"
            ]
        );

        let doc = json!({"version": 4, "report": {"findings": [
            {"id": "TLS-004", "severity": "warning", "subject": "key.pem", "title": "readable"}]}});
        assert_eq!(
            rows(Screen::Diagnostics, &doc).rows[0],
            vec!["warning", "TLS-004", "key.pem", "readable"]
        );

        let set = json!({
            "system": {"panel_version": "0.1.0", "managed": true},
            "modules": {"modules": [{"id": "waf", "state": "enabled"}]},
            "users": [{"email": "o@example.com", "role": "owner", "mfa_enabled": false}],
            "tokens": [{"name": "ci", "expires_at": 9, "scopes": ["read"], "revoked_at": null}]});
        let r = rows(Screen::Settings, &set);
        assert!(
            r.rows
                .contains(&vec!["module".into(), "waf".into(), "enabled".into()])
        );
        assert!(r.rows.iter().any(|x| x[2].contains("no second factor")));
        assert!(r.rows.iter().any(|x| x[1] == "ci" && x[2].contains("read")));
    }

    #[test]
    fn doctor_runs_when_shown_and_on_request_only() {
        let (mut a, rx) = app();
        a.key(key(KeyCode::Char('9')));
        assert_eq!(a.screen, Screen::Diagnostics);
        a.tick(Instant::now());
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Fetch(Screen::Diagnostics, 0))
        ));
        a.done(Done::Fetched(
            Screen::Diagnostics,
            0,
            Ok(json!({"report": {}})),
        ));
        a.tick(Instant::now() + Duration::from_secs(3600));
        assert!(rx.try_recv().is_err(), "not polled");
        a.key(key(KeyCode::Char('r')));
        a.tick(Instant::now());
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Fetch(Screen::Diagnostics, 1))
        ));
        a.key(key(KeyCode::Char('0')));
        assert_eq!(a.screen, Screen::Settings);
    }

    #[test]
    fn containers_are_listed_without_exposing_anything() {
        let v = json!({"enabled": true, "connected": true, "containers": [
            {"name": "shop-web-1", "id": "abc", "compose_project": "shop", "compose_service": "web",
             "networks": {"shop_default": "172.18.0.3"}, "ports": [80], "opted_in": false},
            {"name": "api\u{1b}[2J", "id": "def", "networks": {}, "ports": [], "opted_in": true, "state": "refused"}
        ]});
        let r = rows(Screen::Containers, &v);
        assert_eq!(
            r.rows[0],
            [
                "shop-web-1",
                "shop/web",
                "shop_default 172.18.0.3",
                "80",
                "not exposed"
            ]
        );
        assert_eq!(r.rows[1][4], "labels refused");
        assert!(!r.rows[1][0].contains('\u{1b}'), "sanitized");
        assert!(
            Screen::Containers.sources()[0]
                .path
                .ends_with("/containers")
        );
    }

    #[test]
    fn palette_filters_and_runs_commands() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char(':')));
        for ch in "cert".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        a.key(key(KeyCode::Enter));
        assert_eq!(a.screen, Screen::Certificates);
        a.key(key(KeyCode::Char(':')));
        for ch in "quit".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        assert!(a.key(key(KeyCode::Enter)));
    }

    fn screen_text(a: &App, w: u16, h: u16) -> String {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn stale_data_is_marked_on_screen() {
        let (mut a, _rx) = app();
        a.done(Done::Fetched(
            Screen::Overview,
            0,
            Ok(json!({"version": "0.1.0"})),
        ));
        assert!(!screen_text(&a, 120, 30).contains("STALE"));
        a.done(Done::Fetched(Screen::Overview, 0, Err("down".into())));
        let text = screen_text(&a, 120, 30);
        assert!(text.contains("STALE"), "{text}");
        assert!(text.contains("0.1.0"), "last good data still shown");
        // Table screens too.
        a.key(key(KeyCode::Char('2')));
        a.done(Done::Fetched(
            Screen::Routes,
            0,
            Ok(json!({"document": {"routes": [{"id": "web", "hosts": ["a.example"]}]}})),
        ));
        a.done(Done::Fetched(Screen::Routes, 0, Err("down".into())));
        let text = screen_text(&a, 120, 30);
        assert!(text.contains("STALE"), "{text}");
        assert!(text.contains("a.example"), "{text}");
    }

    fn fetched(a: &mut App, s: Screen, v: Value) {
        let g = a.generation[idx(s)];
        a.done(Done::Fetched(s, g, Ok(v)));
    }

    fn nodes_answer() -> Value {
        let now = i64::try_from(unix_now()).unwrap();
        json!({"version": 12, "nodes": [
            {"name": "edge-1", "address": "10.0.0.5:9901", "kind": "remote", "reachable": true,
             "revision": "admin-12", "in_sync": true, "ready": true, "error": null,
             "cert_not_after": now + 40 * 86_400 + 60, "warnings": []},
            {"name": "local-2", "address": "127.0.0.1:9902", "kind": "local", "reachable": false,
             "revision": null, "in_sync": false, "error": "connection refused\u{1b}[2J",
             "cert_not_after": null, "warnings": ["failed recently; the next automatic attempt is in 30 s"]}],
            "invites": [{"name": "edge-3", "address": "10.0.0.7:9901", "expires_at": now + 1_230,
                         "created_by": "owner@example.com", "code": "NEVER-SHOWN-CODE"}]})
    }

    #[test]
    fn the_nodes_screen_lists_nodes_and_invites_but_never_a_code() {
        assert_eq!(Screen::Nodes.sources()[0].path, "/api/v1/nodes");
        let (mut a, _rx) = app();
        a.go(Screen::Topology);
        a.key(key(KeyCode::Right));
        assert_eq!(a.screen, Screen::Nodes, "→ reaches it after Topology");
        fetched(&mut a, Screen::Nodes, nodes_answer());
        let r = rows(Screen::Nodes, &nodes_answer());
        assert_eq!(
            r.rows[0],
            [
                "edge-1",
                "remote",
                "10.0.0.5:9901",
                "yes",
                "yes",
                "admin-12",
                "40",
                ""
            ]
        );
        assert_eq!(
            r.rows[1][3..7],
            ["no", "no", "-", "-"],
            "local: no cert days"
        );
        assert!(r.rows[1][7].starts_with("connection refused"));
        assert!(r.rows[1][7].contains("next automatic attempt"));
        assert!(!r.rows[1][7].contains('\u{1b}'), "sanitized");
        assert_eq!(r.rows[2][..3], ["edge-3", "invite", "10.0.0.7:9901"]);
        assert_eq!(r.rows[2][7], "invite expires in 20 min");
        let notes = summary(Screen::Nodes, &nodes_answer());
        assert_eq!(notes[0], "Running version 12 · 1 of 2 node(s) in sync");
        assert!(notes.iter().any(|n| n.contains("node invite|remove")));
        for (w, h) in [(40, 10), (80, 24), (200, 60)] {
            let text = screen_text(&a, w, h);
            assert!(!text.contains("NEVER-SHOWN"), "{text}");
        }
        let wide = screen_text(&a, 200, 60);
        assert!(wide.contains("edge-1") && wide.contains("edge-3"), "{wide}");
        // No nodes: said so, nothing to sync.
        fetched(
            &mut a,
            Screen::Nodes,
            json!({"version": 3, "nodes": [], "invites": []}),
        );
        assert!(screen_text(&a, 120, 30).contains("primary gateway only"));
    }

    #[test]
    fn a_node_sync_needs_a_confirmation_and_an_explicit_yes() {
        let (mut a, rx) = app();
        a.go(Screen::Nodes);
        a.key(key(KeyCode::Char('s')));
        assert!(a.status.contains("not loaded"), "{}", a.status);
        fetched(
            &mut a,
            Screen::Nodes,
            json!({"version": 3, "nodes": [], "invites": []}),
        );
        a.key(key(KeyCode::Char('s')));
        assert!(a.confirm.is_none() && a.status.contains("no nodes"));
        fetched(&mut a, Screen::Nodes, nodes_answer());
        a.key(key(KeyCode::Char('s')));
        let c = a.confirm.as_ref().expect("confirmation");
        assert!(c.lines[0].contains("local-2: unreachable"), "{:?}", c.lines);
        assert!(
            !c.lines.iter().any(|l| l.contains("edge-1")),
            "in sync: not listed"
        );
        assert!(c.lines.iter().any(|l| l.contains("version 12")));
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none());
        assert!(rx.try_recv().is_err(), "cancel sends nothing");
        a.key(key(KeyCode::Char('s')));
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(rx.try_recv(), Ok(Job::SyncNodes)));
        assert_eq!(
            sync_summary(&json!({"steps": [
                {"name": "edge-1", "outcome": "in_sync", "error": null},
                {"name": "local-2", "outcome": "failed", "error": "refused", "attempts": 2}]})),
            "sync: edge-1 in_sync, local-2 failed (refused)"
        );
        // The palette offers it, and it asks here from any screen, too.
        a.go(Screen::Routes);
        a.confirm = None;
        a.run(Command::SyncNodes);
        assert_eq!(a.screen, Screen::Nodes);
        assert!(a.confirm.is_some());
        assert!(commands().iter().any(|(_, c)| *c == Command::SyncNodes));
    }

    fn sites_answer() -> Value {
        json!({
            "sites": {"enabled": true,
                      "limits": {"archive_bytes": 268_435_456_u64, "unpacked_bytes": 1_073_741_824_u64,
                                 "entries": 20_000, "releases": 20},
                      "sites": [
                {"name": "docs", "releases": [
                    {"id": "20261216-2", "created": 1_900_000_100, "by": "o@example.com", "files": 12,
                     "bytes": 4096, "root": "/srv/sites/docs/releases/20261216-2", "served": false},
                    {"id": "20261216-1", "created": 1_900_000_000, "by": "o@example.com", "files": 10,
                     "bytes": 2048, "root": "/srv/sites/docs/releases/20261216-1", "served": true}]},
                {"name": "empty", "releases": []}]},
            "config": {"version": 9, "document": {
                "listeners": [{"name": "web"}],
                "upstreams": [{"id": "app"}],
                "routes": [
                    {"id": "docs", "tenant": "t1", "listeners": ["web"], "hosts": ["docs.example"],
                     "middlewares": {"compress": true},
                     "action": {"type": "static", "root": "/srv/sites/docs/releases/20261216-1"}},
                    {"id": "site", "tenant": "t1", "listeners": ["web"], "hosts": ["a.example"],
                     "action": {"type": "forward", "upstream": "app"}}]}}
        })
    }

    #[test]
    fn the_sites_screen_shows_releases_limits_and_the_routes_serving_them() {
        let (mut a, _rx) = app();
        a.go(Screen::Sites);
        fetched(&mut a, Screen::Sites, sites_answer());
        let r = rows(Screen::Sites, &sites_answer());
        assert_eq!(
            r.rows,
            vec![
                vec!["docs", "20261216-2", "2030-03-17 17:48", "12", "4096", "-"],
                vec![
                    "docs",
                    "20261216-1",
                    "2030-03-17 17:46",
                    "10",
                    "2048",
                    "docs"
                ],
                vec!["empty", "no release", "-", "-", "-", "-"],
            ]
        );
        let notes = summary(Screen::Sites, &sites_answer());
        assert_eq!(
            notes[0],
            "Limits: archive 256 MiB, unpacked 1024 MiB, 20000 entries, 20 releases per site"
        );
        // A token that may not read the configuration: the API's flag.
        let mut no_config = sites_answer();
        no_config["config"] = json!({"error": "not allowed with this token"});
        assert_eq!(rows(Screen::Sites, &no_config).rows[1][5], "served");
        assert!(
            summary(Screen::Sites, &no_config)
                .iter()
                .any(|n| n.starts_with("config: not allowed"))
        );
        let off = json!({"sites": {"enabled": false, "sites": []}, "config": {}});
        assert!(summary(Screen::Sites, &off)[0].contains("site-uploads --on"));
        for (w, h) in [(40, 10), (80, 24), (200, 60)] {
            screen_text(&a, w, h);
        }
        assert!(screen_text(&a, 200, 60).contains("20261216-2"));
    }

    #[test]
    fn serving_a_release_is_checked_previewed_and_applied_only_after_a_yes() {
        let (mut a, rx) = app();
        a.go(Screen::Sites);
        a.key(key(KeyCode::Char('s')));
        assert!(a.form.is_none() && a.status.contains("not loaded"));
        fetched(&mut a, Screen::Sites, sites_answer());
        // The newest release; the route serving the site is offered.
        a.key(key(KeyCode::Char('s')));
        let f = a.form.as_ref().expect("form");
        assert_eq!(f.fields[0].1, "docs");
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_none());
        let Ok(Job::PreviewServe {
            base,
            old,
            new,
            note,
            ..
        }) = rx.try_recv()
        else {
            panic!("a preview job")
        };
        assert_eq!(base, Some(9), "the version the screen read");
        assert_eq!(old, sites_answer()["config"]["document"]);
        // The same document `site serve` builds: the route's action
        // becomes a static root at the release; the rest is kept.
        assert_eq!(
            new["routes"][0]["action"],
            json!({"type": "static", "root": "/srv/sites/docs/releases/20261216-2"})
        );
        assert_eq!(new["routes"][0]["middlewares"], json!({"compress": true}));
        assert_eq!(new["routes"][1], old["routes"][1]);
        assert_eq!(
            note,
            "terminal: serve docs release 20261216-2 on route docs"
        );
        assert!(rx.try_recv().is_err(), "nothing applied before the preview");
        let preview = || Done::Preview {
            title: "Serve docs 20261216-2 on route docs?".into(),
            pending: Pending::Apply {
                document: new.clone(),
                note: note.clone(),
            },
            base,
            changes: Ok(vec![Change {
                path: "/routes/0/action/root".into(),
                op: "changed",
                old: None,
                new: None,
            }]),
            notes: Vec::new(),
        };
        a.done(preview());
        assert!(a.confirm.is_some());
        a.key(key(KeyCode::Char('n')));
        assert!(rx.try_recv().is_err(), "cancel sends nothing");
        a.done(preview());
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Apply {
            document,
            base,
            note,
        }) = rx.try_recv()
        else {
            panic!("an apply job")
        };
        assert_eq!((document, base), (new.clone(), Some(9)));
        assert!(note.contains("20261216-2"));

        // The release already served: nothing to do.
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('s')));
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("already serves"), "{}", a.status);
        assert!(rx.try_recv().is_err());
        // An unknown route keeps the form open.
        a.key(key(KeyCode::Char('s')));
        a.form.as_mut().expect("form").fields[0].1 = "nope".into();
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_some() && a.status.contains("no route nope"));
        a.key(key(KeyCode::Esc));
        // A site without a release has nothing to serve.
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('s')));
        assert!(a.form.is_none() && a.status.contains("select a release"));
        assert!(with_site_served(&json!({"routes": []}), "x", "").is_err());
    }

    #[test]
    fn a_release_is_served_on_a_route_that_did_something_else_before() {
        let doc = |action: Value| json!({"routes": [{"id": "site", "action": action}]});
        let served = |action: Value| -> Value {
            let (new, _) = with_site_served(&doc(action), "site", "/srv/r2").unwrap();
            let action = new["routes"][0]["action"].clone();
            // As the gateway reads it: a setting it does not know is refused.
            serde_json::from_value::<ployrix_gateway_config::RouteAction>(action.clone())
                .unwrap_or_else(|e| panic!("{action}: {e}"));
            action
        };
        let fresh = json!({"type": "static", "root": "/srv/r2"});
        assert_eq!(
            served(json!({"type": "forward", "upstream": "app"})),
            fresh,
            "a static site has no upstream"
        );
        assert_eq!(
            served(json!({"type": "redirect_https", "status": 308})),
            fresh
        );
        assert_eq!(
            served(json!({"type": "static", "root": "/srv/r1", "fallback": "/index.html"})),
            json!({"type": "static", "root": "/srv/r2", "fallback": "/index.html"}),
            "the settings of a site stay"
        );
        // The other name of the site goes along, and what is lost is said.
        let doc = json!({"routes": [
            {"id": "site", "hosts": ["a.example"], "retry": {"attempts": 2},
             "action": {"type": "forward", "upstream": "app"}},
            {"id": "alias", "hosts": ["www.a.example"],
             "middlewares": {"redirect": {"to": "https://a.example"}},
             "action": {"type": "static", "root": "/srv/r1"}}]});
        let (new, said) = with_site_served(&doc, "site", "/srv/r2").unwrap();
        assert_eq!(new["routes"][1]["action"]["root"], "/srv/r2");
        assert!(said[0].ends_with("can have it: retry"), "{said:?}");
        assert!(said[1].starts_with("route alias"), "{said:?}");
    }

    #[test]
    fn the_inspector_asks_as_route_explain_does_and_shows_the_rivals() {
        let (mut a, rx) = app();
        a.run(Command::Inspect);
        assert_eq!(a.screen, Screen::Inspector);
        assert!(a.form.is_some(), "the palette opens the question");
        a.key(key(KeyCode::Esc));
        a.tick(Instant::now());
        assert!(rx.try_recv().is_err(), "never polled");
        assert!(screen_text(&a, 120, 30).contains("i asks"));
        a.key(key(KeyCode::Char('i')));
        for ch in "shop.test".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        a.key(key(KeyCode::Tab));
        // The path field starts as "/", selected: typing replaces it.
        for ch in "/api/x".chars() {
            a.key(key(KeyCode::Char(ch)));
        }
        a.key(key(KeyCode::Tab));
        a.form.as_mut().expect("form").fields[2].1 = "post".into();
        a.key(key(KeyCode::Enter));
        let Ok(Job::Inspect(req, g)) = rx.try_recv() else {
            panic!("an inspect job")
        };
        assert_eq!(
            req,
            json!({"host": "shop.test", "path": "/api/x", "method": "POST", "headers": {}})
        );
        let answer = json!({"method": "POST", "host": "shop.test", "path": "/api/x", "generation": 4,
            "listeners": [
                {"listener": "web", "route": "api", "acme_challenge": false,
                 "chosen": {"id": "api", "action": "forward", "target": "api-up", "middlewares": ["compress"],
                            "path_prefix": "/api", "path_exact": false, "methods": ["POST"],
                            "header_names": ["x-key"], "priority": 0, "chosen": true},
                 "candidates": [
                    {"id": "api", "chosen": true},
                    {"id": "site", "action": "static", "target": "/srv/www", "middlewares": [],
                     "path_prefix": "/", "path_exact": false, "methods": [], "header_names": [],
                     "priority": 0, "chosen": false}]},
                {"listener": "edge", "route": null, "chosen": null, "candidates": []},
                {"listener": "tls", "protocol": "tcp"}]});
        a.done(Done::Fetched(Screen::Inspector, g, Ok(answer.clone())));
        let r = rows(Screen::Inspector, &answer);
        assert_eq!(
            r.rows[0],
            [
                "web",
                "chosen",
                "api",
                "forward → api-up · compress",
                "prefix /api, methods POST, headers x-key, priority 0"
            ]
        );
        assert_eq!(
            r.rows[1][..4],
            ["web", "rival", "site", "static → /srv/www"]
        );
        assert_eq!(r.rows[2][1..4], ["none", "-", "no route (404)"]);
        assert_eq!(r.rows[3][1], "tcp");
        assert_eq!(
            summary(Screen::Inspector, &answer)[0],
            "POST shop.test/api/x · generation 4"
        );
        for (w, h) in [(40, 10), (80, 24), (200, 60)] {
            screen_text(&a, w, h);
        }
        assert!(screen_text(&a, 200, 60).contains("no route (404)"));
        // r asks the same question again; an older answer is dropped.
        a.key(key(KeyCode::Char('r')));
        let Ok(Job::Inspect(again, g2)) = rx.try_recv() else {
            panic!("asked again")
        };
        assert_eq!((again, g2), (req, g + 1));
        a.done(Done::Fetched(Screen::Inspector, g, Err("late".into())));
        assert!(matches!(a.data[idx(Screen::Inspector)], Data::Ready(_)));
        // The form remembers the question; local refusals keep it open.
        a.key(key(KeyCode::Char('i')));
        assert_eq!(a.form.as_ref().expect("form").fields[0].1, "shop.test");
        let mut fields: Vec<(&'static str, String)> =
            INSPECT_FIELDS.iter().map(|l| (*l, String::new())).collect();
        assert!(inspect_request(&fields).is_err(), "no host");
        fields[0].1 = "a.test".into();
        assert_eq!(
            inspect_request(&fields).unwrap(),
            json!({"host": "a.test", "path": "/", "method": "GET", "headers": {}})
        );
        fields[1].1 = "no-slash".into();
        assert!(inspect_request(&fields).is_err());
        fields[1].1 = "/".into();
        fields[2].1 = "GET /".into();
        assert!(inspect_request(&fields).is_err());
    }

    #[test]
    fn every_screen_renders_empty_failed_and_small() {
        let (mut a, _rx) = app();
        for s in Screen::ALL {
            a.go(s);
            for (w, h) in [(30, 8), (40, 10), (80, 24)] {
                screen_text(&a, w, h);
            }
            a.done(Done::Fetched(s, a.generation[idx(s)], Err("down".into())));
            assert!(screen_text(&a, 80, 24).contains("down"), "{s:?}");
        }
        assert!(
            screen_text(&a, 120, 30).contains("· Inspector"),
            "screens past the tenth have no digit"
        );
    }

    #[test]
    fn layouts_render_at_small_and_wide_sizes() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let (mut a, _rx) = app();
        a.done(Done::Fetched(
            Screen::Overview,
            0,
            Ok(json!({"version": "0.1.0", "routes": 2})),
        ));
        for (w, h) in [(40, 10), (80, 24), (200, 60)] {
            let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
            t.draw(|f| a.draw(f)).unwrap();
        }
        a.key(key(KeyCode::Char(':')));
        let mut t = Terminal::new(TestBackend::new(30, 8)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
    }

    // ---- Workflows added with the management API's newer endpoints ----

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    fn type_text(a: &mut App, t: &str) {
        for ch in t.chars() {
            a.key(key(KeyCode::Char(ch)));
        }
    }

    fn set_field(a: &mut App, i: usize, v: &str) {
        let f = a.form.as_mut().expect("a form");
        f.fields[i].1 = v.into();
    }

    fn drain(rx: &mpsc::Receiver<Job>) {
        while rx.try_recv().is_ok() {}
    }

    fn temp_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ployrix-manage-app-{}",
            ployrix_security::random_token().unwrap()
        ));
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn secret_document() -> Value {
        json!({
            "listeners": [{"name": "web"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.1:80"}]},
                          {"id": "free", "tenant": "t", "targets": [{"address": "10.0.0.2:80"}]}],
            "routes": [{"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.example"],
                        "middlewares": {"basic_auth": [{"username": "ops", "hash": "$2b$12$SECRETHASH"}]},
                        "action": {"type": "forward", "upstream": "app"}}]
        })
    }

    fn routes_loaded() -> (App, mpsc::Receiver<Job>) {
        let (mut a, rx) = app();
        a.go(Screen::Routes);
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 7, "document": secret_document()}),
        );
        (a, rx)
    }

    #[test]
    fn a_container_is_routed_by_the_domain_engine_then_offered_a_preset() {
        let (mut a, rx) = app();
        a.go(Screen::Containers);
        fetched(
            &mut a,
            Screen::Containers,
            json!({"enabled": true, "containers": [{"name": "shop-web-1", "id": "abc",
                "networks": {"shop_default": "172.20.0.5"}, "ports": [8080], "opted_in": false}]}),
        );
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_ref().expect("the container form");
        assert_eq!(f.fields[1], (build::CONTAINER_PORT, "8080".into()));
        assert_eq!(f.fields[2].1, "shop_default", "its network");
        type_text(&mut a, "shop.example");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(r)) = rx.try_recv() else {
            panic!("a domain plan")
        };
        assert_eq!(r["target"], "172.20.0.5:8080");
        // The planned document is previewed; y applies it and the preset
        // form follows for the route it made.
        let planned = json!({"routes": [{"id": "shop-example", "hosts": ["www.shop.example"],
                                         "action": {"type": "forward", "upstream": "shop-example"}}]});
        a.done(Done::Preview {
            title: "Add domain shop.example?".into(),
            pending: Pending::Apply {
                document: planned,
                note: "terminal: domain shop.example".into(),
            },
            base: Some(3),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Apply { base: Some(3), .. })
        ));
        a.done(Done::Changed(Ok(json!({"version": 4}))));
        let f = a.form.as_ref().expect("the preset step");
        assert_eq!(f.kind, FormKind::App("shop-example".into()));
        // A failed apply offers nothing.
        a.form = None;
        a.asked.push_back(Asked {
            follow: Some(Follow::App("x".into())),
            ..Asked::default()
        });
        a.done(Done::Changed(Err("conflict".into())));
        assert!(a.form.is_none());
    }

    #[test]
    fn labels_are_shown_to_copy_and_nothing_is_applied() {
        let (mut a, rx) = app();
        a.go(Screen::Containers);
        a.key(key(KeyCode::Char('l')));
        assert_eq!(a.form.as_ref().expect("form").title, "Labels for a service");
        type_text(&mut a, "a.example");
        a.key(key(KeyCode::Enter));
        let Ok(Job::Labels(body)) = rx.try_recv() else {
            panic!("a label request")
        };
        assert_eq!(body["hosts"], json!(["a.example"]));
        a.done(Done::Show(Ok(Viewer {
            title: "Labels".into(),
            lines: (0..50).map(|i| format!("line {i}")).collect(),
            scroll: 0,
        })));
        a.key(key(KeyCode::Down));
        assert_eq!(a.viewer.as_ref().expect("viewer").scroll, 1);
        let text = screen_text(&a, 80, 24);
        assert!(
            text.contains("line 1") && !text.contains("line 0 "),
            "{text}"
        );
        a.key(key(KeyCode::Char('q')));
        assert!(a.viewer.is_none(), "closed, not quit");
        assert!(rx.try_recv().is_err(), "nothing applied");
        // Back in the form, as typed, to change and build again.
        let f = a.form.as_ref().expect("the label form returns");
        assert_eq!(f.fields[0].1, "a.example");
        assert_eq!(f.fields[6].1, "yes", "compression on, as in the panel");
        a.key(key(KeyCode::Esc));
        assert!(a.form.is_none());
    }

    #[test]
    fn the_label_builder_shows_the_api_refusal_inside_the_form() {
        let (mut a, rx) = app();
        a.go(Screen::Containers);
        a.key(key(KeyCode::Char('l')));
        // A local check: no host name.
        a.key(key(KeyCode::Enter));
        let f = a.form.as_ref().expect("the form stays open");
        assert_eq!(f.error.as_deref(), Some("give at least one host name"));
        assert!(rx.try_recv().is_err(), "nothing sent");
        type_text(&mut a, "*.example.com");
        a.form.as_mut().expect("form").fields[4].1 = "acme".into();
        a.key(key(KeyCode::Enter));
        assert!(matches!(rx.try_recv(), Ok(Job::Labels(_))));
        assert!(a.form.is_none(), "waiting for the API");
        let refusal =
            "a wildcard name needs tls off or file (no HTTP-01 certificate) (HTTP 400)".to_owned();
        a.done(Done::Show(Err(refusal.clone())));
        let f = a.form.as_ref().expect("the form comes back");
        assert_eq!(f.error.as_ref(), Some(&refusal));
        assert_eq!(f.fields[0].1, "*.example.com", "what was typed stays");
        let text = screen_text(&a, 100, 40);
        assert!(
            text.contains("! a wildcard name needs tls off or file"),
            "{text}"
        );
        // Fixed and built again: the error goes.
        a.form.as_mut().expect("form").fields[4].1 = "off".into();
        a.key(key(KeyCode::Enter));
        assert!(matches!(rx.try_recv(), Ok(Job::Labels(b)) if b["tls"] == "off"));
        a.done(Done::Show(Ok(Viewer {
            title: "Labels".into(),
            lines: build::labels_view(&json!({
                "labels": {"ployrix.gateway.enable": "true"},
                "compose": "labels:\n  - \"ployrix.gateway.enable=true\"",
                "docker_run": "--label 'ployrix.gateway.enable=true'"})),
            scroll: 0,
        })));
        let text = screen_text(&a, 100, 40);
        assert!(
            text.contains("\nlabels:") || text.contains(" labels:"),
            "{text}"
        );
        a.key(key(KeyCode::Char('x')));
        assert!(a.form.as_ref().expect("form").error.is_none());
    }

    fn live_app() -> (App, mpsc::Receiver<Job>, tokio::sync::watch::Receiver<bool>) {
        let (mut a, rx) = app();
        let (tx, open) = tokio::sync::watch::channel(false);
        a.live = Some(tx);
        (a, rx, open)
    }

    fn live_reading(at: u64, rps: Option<f64>) -> live::Msg {
        live::Msg::Traffic(json!({"at_ms": at, "interval_ms": 2000, "routes": [
            {"route": "shop", "total": 500, "five_xx": 7, "rps": rps,
             "by_class": {"2xx": 9.5, "5xx": 0.5}, "p50_ms": 3.0, "p95_ms": 12.5}]}))
    }

    #[test]
    fn the_stream_is_open_only_while_traffic_is_in_front() {
        let (mut a, rx, open) = live_app();
        a.tick(Instant::now());
        assert!(!*open.borrow(), "Overview: no stream");
        assert_eq!(a.live_mode, LiveMode::Off);
        drain(&rx);
        a.go(Screen::Traffic);
        a.tick(Instant::now());
        assert!(*open.borrow(), "Traffic in front: stream open");
        assert_eq!(a.live_mode, LiveMode::Connecting);
        assert!(
            rx.try_recv().is_err(),
            "no polling while the stream connects"
        );
        assert_eq!(a.traffic_mode(Instant::now()), "CONNECTING");
        a.go(Screen::Topology);
        a.tick(Instant::now());
        assert!(!*open.borrow(), "closed when another screen is in front");
        assert_eq!(a.live_mode, LiveMode::Off);
        // A reading that was on its way is dropped.
        a.live_msgs(vec![live_reading(1, Some(1.0))]);
        assert!(matches!(a.data[idx(Screen::Traffic)], Data::Empty));
    }

    #[test]
    fn live_readings_fill_the_table_and_go_stale_without_new_ones() {
        let (mut a, rx, _open) = live_app();
        a.go(Screen::Traffic);
        a.tick(Instant::now());
        a.live_msgs(vec![
            live::Msg::Connecting(1),
            live_reading(2_000, Some(10.0)),
        ]);
        assert_eq!(a.live_mode, LiveMode::Live);
        assert_eq!(a.traffic_mode(Instant::now()), "LIVE");
        let Data::Ready(v) = &a.data[idx(Screen::Traffic)] else {
            panic!("ready")
        };
        assert_eq!(
            rows(Screen::Traffic, v).rows[0],
            ["shop", "10.00", "0.50", "3.0 ms", "12.5 ms", "500", "7"]
        );
        assert!(summary(Screen::Traffic, v)[0].starts_with("Live"));
        let text = screen_text(&a, 120, 30);
        assert!(text.contains("Traffic · LIVE · 1 of 1"), "{text}");
        a.tick(Instant::now() + Duration::from_secs(60));
        assert!(rx.try_recv().is_err(), "a live screen is not polled");
        // No rate yet (a new route): shown as '-', never as zero.
        a.live_msgs(vec![live_reading(4_000, None)]);
        let Data::Ready(v) = &a.data[idx(Screen::Traffic)] else {
            panic!("ready")
        };
        assert_eq!(rows(Screen::Traffic, v).rows[0][1..3], ["-", "-"]);
        assert_eq!(
            a.traffic_mode(Instant::now() + LIVE_STALE + Duration::from_secs(1)),
            "STALE"
        );
        // The panel could not read the gateway: last reading kept, STALE.
        a.live_msgs(vec![live::Msg::Gateway("gateway down".into())]);
        assert_eq!(a.traffic_mode(Instant::now()), "STALE");
        assert!(a.status.contains("gateway down"));
        // A lost connection while reconnecting: still the last numbers.
        a.live_msgs(vec![live::Msg::Failed(1, "reset".into())]);
        assert_eq!(a.live_mode, LiveMode::Connecting);
        assert_eq!(a.traffic_mode(Instant::now()), "STALE");
    }

    #[test]
    fn a_failed_stream_falls_back_to_polling_and_back_to_live() {
        let (mut a, rx, _open) = live_app();
        a.go(Screen::Traffic);
        a.tick(Instant::now());
        a.live_msgs(vec![live_reading(2_000, Some(10.0))]);
        a.live_msgs(vec![
            live::Msg::Failed(1, "refused".into()),
            live::Msg::Failed(2, "refused".into()),
            live::Msg::Failed(3, "refused".into()),
            live::Msg::Fallback("refused".into()),
        ]);
        assert_eq!(a.live_mode, LiveMode::Polling);
        assert!(a.status.contains("polling every 5 s"));
        a.tick(Instant::now());
        let Ok(Job::Fetch(Screen::Traffic, g)) = rx.try_recv() else {
            panic!("polls /traffic/routes")
        };
        let reading = |at: u64, total: u64| {
            json!({"at_ms": at, "routes": [{"route": "shop", "total": total,
                   "requests": {"2xx": total}, "p50_ms": 4.0, "p95_ms": 30.0}]})
        };
        a.done(Done::Fetched(Screen::Traffic, g, Ok(reading(10_000, 600))));
        let Data::Ready(v) = &a.data[idx(Screen::Traffic)] else {
            panic!("ready")
        };
        assert!(
            v["previous"].is_null(),
            "a live reading is no base for rates"
        );
        assert_eq!(rows(Screen::Traffic, v).rows[0][1], "-");
        assert_eq!(a.traffic_mode(Instant::now()), "POLLING");
        a.tick(Instant::now() + Duration::from_secs(6));
        let Ok(Job::Fetch(Screen::Traffic, g)) = rx.try_recv() else {
            panic!("polled every 5 s")
        };
        a.done(Done::Fetched(Screen::Traffic, g, Err("down".into())));
        assert_eq!(a.traffic_mode(Instant::now()), "STALE");
        // The stream works again: live, and polling stops.
        a.live_msgs(vec![live_reading(20_000, Some(3.0))]);
        assert_eq!(a.traffic_mode(Instant::now()), "LIVE");
        a.tick(Instant::now() + Duration::from_secs(60));
        assert!(rx.try_recv().is_err(), "no polling once live again");
        // A poll answer that was on its way is dropped.
        a.done(Done::Fetched(Screen::Traffic, g, Ok(reading(30_000, 900))));
        let Data::Ready(v) = &a.data[idx(Screen::Traffic)] else {
            panic!("ready")
        };
        assert_eq!(v["live"], true);
    }

    #[test]
    fn the_route_form_offers_the_redirect_action_and_no_redirect_status_for_respond() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('n')));
        set_field(&mut a, 0, "to-github");
        set_field(&mut a, 1, "code.example");
        a.form.as_mut().expect("form").at = rf::ACTION;
        for _ in 0..3 {
            a.key(key(KeyCode::Right));
        }
        let f = a.form.as_ref().expect("form");
        assert_eq!(f.fields[rf::ACTION].1, "redirect");
        assert_eq!(f.choices[rf::STATUS][0], "302", "the redirect's statuses");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("URL"), "{}", a.status);
        set_field(&mut a, rf::TO, "https://github.com/ployrix/gateway");
        a.form.as_mut().expect("form").at = rf::KEEP_QUERY;
        a.key(key(KeyCode::Right));
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, .. }) = rx.try_recv() else {
            panic!("a preview: {}", a.status)
        };
        let r = arr(&new["routes"])
            .find(|r| r["id"] == "to-github")
            .expect("route");
        assert_eq!(
            r["action"],
            json!({"type": "redirect", "to": "https://github.com/ployrix/gateway", "keep_query": true})
        );
        // respond: its Status offers no redirect status, and one typed in
        // is refused before anything is sent.
        a.key(key(KeyCode::Char('n')));
        set_field(&mut a, 0, "gone");
        set_field(&mut a, 1, "gone.example");
        a.form.as_mut().expect("form").at = rf::ACTION;
        for _ in 0..4 {
            a.key(key(KeyCode::Right));
        }
        let f = a.form.as_ref().expect("form");
        assert_eq!(f.fields[rf::ACTION].1, "respond");
        assert!(!f.choices[rf::STATUS].is_empty());
        assert!(
            f.choices[rf::STATUS].iter().all(|c| !c.starts_with('3')),
            "{:?}",
            f.choices[rf::STATUS]
        );
        // Typing the action changes the choices too.
        a.form.as_mut().expect("form").focus(rf::ACTION);
        type_text(&mut a, "redirect_https");
        assert_eq!(a.form.as_ref().expect("form").choices[rf::STATUS][0], "308");
        a.form.as_mut().expect("form").focus(rf::ACTION);
        type_text(&mut a, "respond");
        set_field(&mut a, rf::STATUS, "301");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("redirect action"), "{}", a.status);
        assert!(rx.try_recv().is_err(), "nothing sent");
    }

    #[test]
    fn redirect_routes_show_their_status_and_target_in_the_list_and_topology() {
        let doc = json!({
        "listeners": [{"name": "web", "protocol": "http", "address": ":80"}],
        "upstreams": [],
        "routes": [
            {"id": "away", "hosts": ["old.test"], "listeners": ["web"],
             "action": {"type": "redirect", "to": "https://new.test/x", "status": 301, "keep_query": true}},
            {"id": "tmp", "hosts": ["tmp.test"], "listeners": ["web"],
             "action": {"type": "redirect", "to": "https://elsewhere.test/"}}
        ]});
        let r = rows(Screen::Routes, &json!({"version": 1, "document": doc}));
        assert_eq!(r.rows[0][3], "redirect 301 → https://new.test/x (+query)");
        assert_eq!(
            r.rows[1][3], "redirect 302 → https://elsewhere.test/",
            "302 when left out"
        );
        let lines: Vec<String> = topology::lines(&json!({"config": {"document": doc}}))
            .iter()
            .map(topology::indented)
            .collect();
        let all = lines.join("\n");
        assert!(all.contains("redirect 301 https://new.test/x"), "{all}");
        assert!(
            all.contains("redirect 302 https://elsewhere.test/"),
            "{all}"
        );
    }

    /// Where the domain form asks about HTTPS, with an upstream to choose.
    const HTTPS_FIELD: usize = 3;

    /// Answers the question `label`.
    fn fill(f: &mut Form, label: &str, value: &str) {
        let field = f.fields.iter_mut().find(|(l, _)| *l == label);
        field.expect("the question").1 = value.into();
    }

    /// Whoever turns automatic certificates on is asked for their issuer's
    /// terms, once.
    #[test]
    fn the_first_domain_asks_for_the_terms_of_its_certificate() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        let plan = |a: &mut App, agree: Option<&str>| {
            a.key(key(KeyCode::Char('a')));
            let f = a.form.as_mut().expect("the domain wizard");
            fill(f, df::DOMAIN, "shop.example");
            fill(f, df::TARGET, "3000");
            if let Some(agree) = agree {
                fill(f, ACME_FIELDS[0], agree);
                fill(f, ACME_FIELDS[1], "ops@shop.example");
            }
            a.key(key(KeyCode::Enter));
            match rx.try_recv() {
                Ok(Job::PlanDomain(r)) => r,
                _ => panic!("a domain plan: {}", a.status),
            }
        };
        let r = plan(&mut a, Some("yes"));
        assert_eq!(
            r["acme"],
            json!({"agree_to_terms": true, "email": "ops@shop.example"})
        );
        // Never without a yes; the server says whether one is needed.
        assert!(plan(&mut a, Some("no")).get("acme").is_none());

        let mut document = secret_document();
        document["acme"] = json!({"certificates": []});
        let v = json!({"version": 8, "document": document});
        fetched(&mut a, Screen::Routes, v);
        drain(&rx);
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_ref().expect("the domain wizard");
        assert!(f.fields.iter().all(|(l, _)| !ACME_FIELDS.contains(l)));
        a.key(key(KeyCode::Esc));
        assert!(plan(&mut a, None).get("acme").is_none());
    }

    /// Whether the open form asks for the terms.
    fn asks_for_the_terms(a: &App) -> bool {
        let f = a.form.as_ref().expect("a form");
        f.fields.iter().any(|(l, _)| *l == ACME_FIELDS[0])
    }

    #[test]
    fn the_terms_are_asked_by_what_runs_now() {
        let with = json!({"version": 6, "document": {"version": 1, "acme": {}}});
        let without = json!({"version": 7, "document": secret_document()});
        // Topology was read before a rollback took the automatic
        // certificates away.
        let (mut a, _rx) = app();
        fetched(&mut a, Screen::Topology, json!({"config": with.clone()}));
        a.go(Screen::Routes);
        a.done(Done::Changed(Ok(json!({"version": 7}))));
        fetched(&mut a, Screen::Routes, without.clone());
        a.run(Command::AddDomain);
        assert!(asks_for_the_terms(&a));
        a.key(key(KeyCode::Esc));
        // Another client took them away: the later reading counts.
        fetched(&mut a, Screen::Topology, json!({"config": with.clone()}));
        fetched(&mut a, Screen::Routes, without);
        a.run(Command::AddDomain);
        assert!(asks_for_the_terms(&a));
        a.key(key(KeyCode::Esc));
        // A form that is not opened from a configuration: asked when
        // nothing was read since the last change, not when they are on.
        fetched(&mut a, Screen::Routes, with);
        a.run(Command::Migrate);
        assert!(!asks_for_the_terms(&a));
        a.key(key(KeyCode::Esc));
        a.done(Done::Changed(Ok(json!({"version": 8}))));
        a.run(Command::Migrate);
        assert!(asks_for_the_terms(&a));
    }

    #[test]
    fn terms_that_were_not_asked_for_are_asked_after_the_refusal() {
        let (mut a, rx) = routes_loaded();
        let mut document = secret_document();
        document["acme"] = json!({"certificates": []});
        let v = json!({"version": 8, "document": document});
        fetched(&mut a, Screen::Routes, v);
        send_domain(&mut a, "shop.example");
        // They were turned off in the web panel meanwhile.
        let e = "shop.example needs one: agree to Let's Encrypt's terms of service to get one";
        a.done(preview_of("t", Err(e.into())));
        let f = a.form.as_mut().expect("the form is back");
        assert_eq!(f.fields[f.at].0, ACME_FIELDS[0]);
        assert_eq!(f.choices[f.at], ["no", "yes"]);
        fill(f, ACME_FIELDS[0], "yes");
        fill(f, ACME_FIELDS[1], "ops@shop.example");
        drain(&rx);
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(r)) = rx.try_recv() else {
            panic!("a domain plan: {}", a.status)
        };
        assert_eq!(r["domain"], "shop.example");
        assert_eq!(
            r["acme"],
            json!({"agree_to_terms": true, "email": "ops@shop.example"})
        );
    }

    #[test]
    fn the_domain_wizard_browses_for_a_folder() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('a')));
        a.key(key(KeyCode::Tab));
        let f = a.form.as_ref().expect("the domain wizard");
        assert_eq!(f.fields[f.at].0, df::TARGET);
        a.key(ctrl('o'));
        assert!(a.picker.is_some(), "{}", a.status);
        a.picker_action(picker::Action::Choose("/srv/www".into()));
        fill(a.form.as_mut().expect("the form"), df::DOMAIN, "a.example");
        drain(&rx);
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(r)) = rx.try_recv() else {
            panic!("a domain plan: {}", a.status)
        };
        assert_eq!(r["target"], "/srv/www");
    }

    #[test]
    fn the_domain_wizard_sends_a_redirect_through_the_domain_engine() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_mut().expect("the domain wizard");
        // First what every domain needs. (Certificates are off yet.)
        let first: Vec<_> = f.fields.iter().map(|(l, _)| *l).take(6).collect();
        let [agree, email] = ACME_FIELDS;
        assert_eq!(
            first,
            [
                df::DOMAIN,
                df::TARGET,
                df::UPSTREAM,
                df::HTTPS,
                agree,
                email
            ]
        );
        assert_eq!(f.choices[4], ["no", "yes"]);
        fill(f, df::DOMAIN, "old.example");
        fill(f, df::REDIRECT, "new.example/");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(request)) = rx.try_recv() else {
            panic!("a redirect plan: {}", a.status)
        };
        assert_eq!(request["domain"], "old.example");
        assert_eq!(request["redirect_to"], "https://new.example/");
        for not in ["upstream", "target", "keep"] {
            assert!(request.get(not).is_none(), "{request}");
        }
        assert_eq!(request["redirect_status"], 308);
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_mut().expect("the domain wizard");
        fill(f, df::DOMAIN, "old.example");
        fill(f, df::REDIRECT, "new.example");
        fill(f, df::KEEP, "none");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PlanDomain(request)) = rx.try_recv() else {
            panic!("a redirect plan: {}", a.status)
        };
        assert_eq!(request["keep"], "none");
        // A target and a URL: refused, the form stays.
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_mut().expect("the domain wizard");
        fill(f, df::DOMAIN, "old.example");
        fill(f, df::TARGET, "10.0.0.1:80");
        fill(f, df::REDIRECT, "https://new.example/");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("not both"), "{}", a.status);
        assert!(a.form.is_some());
    }

    #[test]
    fn an_unclear_answer_about_the_terms_is_refused() {
        let mut f = vec![
            (df::DOMAIN, "shop.example".to_owned()),
            (df::TARGET, "3000".to_owned()),
            (df::HTTPS, "yes".to_owned()),
            (ACME_FIELDS[0], "agree".to_owned()),
        ];
        let e = domain_request(&f).unwrap_err();
        assert!(e.contains("terms") && e.contains("yes or no"), "{e}");
        f[3].1 = "no".into();
        assert!(domain_request(&f).unwrap().get("acme").is_none());
        // Nothing is asked of a domain without HTTPS.
        f[2].1 = "no".into();
        f[3].1 = "agree".into();
        assert!(domain_request(&f).is_ok());
    }

    #[test]
    fn what_a_redirect_keeps_is_not_dropped_without_a_redirect() {
        let mut f = vec![
            (df::DOMAIN, "shop.example".to_owned()),
            (df::TARGET, "3000".to_owned()),
            (df::KEEP, "path".to_owned()),
        ];
        assert!(domain_request(&f).is_ok(), "as the form starts");
        f[2].1 = "none".into();
        let e = domain_request(&f).unwrap_err();
        assert!(e.contains("website"), "{e}");
    }

    #[test]
    fn the_topology_screen_draws_the_tree_from_two_reads() {
        let (mut a, rx) = app();
        a.go(Screen::Topology);
        a.tick(Instant::now());
        let Ok(Job::Fetch(Screen::Topology, g)) = rx.try_recv() else {
            panic!("fetch")
        };
        assert_eq!(
            Screen::Topology
                .sources()
                .iter()
                .map(|x| x.path)
                .collect::<Vec<_>>(),
            ["/api/v1/config", "/api/v1/gateway/status"]
        );
        let answer = combine(vec![
            (
                "config",
                Ok(json!({"version": 1, "document": {
                    "listeners": [{"name": "web", "protocol": "http", "address": ":80"}],
                    "upstreams": [{"id": "app", "targets": [{"address": "10.0.0.1:80"}]}],
                    "routes": [{"id": "r1", "hosts": ["a.test"], "listeners": ["web"],
                                "action": {"type": "forward", "upstream": "app"},
                                "middlewares": {"compress": true}}]}})),
            ),
            (
                "status",
                Ok(json!({"upstreams": [{"id": "app", "targets": [
                    {"address": "10.0.0.1:80", "healthy": false}]}]})),
            ),
        ])
        .expect("combined");
        a.done(Done::Fetched(Screen::Topology, g, Ok(answer)));
        let text = screen_text(&a, 120, 30);
        for want in [
            "listener web (http) :80",
            "a.test",
            "/  → forward  (route r1)",
            "middlewares: compress",
            "upstream app  1 unhealthy",
            "✕ 10.0.0.1:80  unhealthy",
            "live target health",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        a.filter = "10.0.0.1".into();
        assert_eq!(a.visible_len(), 1);
    }

    #[test]
    fn the_folder_picker_fills_a_field_with_what_the_api_listed() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('n')));
        assert_eq!(
            a.form.as_ref().expect("form").fields.len(),
            ROUTE_FIELDS.len()
        );
        a.key(ctrl('o'));
        assert!(a.picker.is_none(), "the ID field takes no folder");
        a.form.as_mut().expect("form").at = rf::ROOT;
        a.key(ctrl('o'));
        let Ok(Job::Browse {
            generation,
            at: None,
        }) = rx.try_recv()
        else {
            panic!("the roots first")
        };
        a.done(Done::Browse {
            generation,
            roots: true,
            answer: Ok(json!({"roots": [{"root": 0, "path": "/srv"}]})),
        });
        let Ok(Job::Browse {
            generation,
            at: Some((0, p)),
        }) = rx.try_recv()
        else {
            panic!("the only root, opened")
        };
        assert_eq!(p, "");
        // An answer to an older request is dropped.
        a.done(Done::Browse {
            generation: generation - 1,
            roots: false,
            answer: Ok(json!({"root": 0, "path": "x", "absolute": "/old", "entries": []})),
        });
        a.done(Done::Browse {
            generation,
            roots: false,
            answer: Ok(json!({"root": 0, "path": "", "absolute": "/srv",
                              "entries": [{"name": "www", "kind": "dir"}]})),
        });
        assert!(screen_text(&a, 100, 30).contains("www/"));
        a.key(key(KeyCode::Enter));
        let Ok(Job::Browse {
            generation,
            at: Some((0, p)),
        }) = rx.try_recv()
        else {
            panic!("into www")
        };
        assert_eq!(p, "www");
        a.done(Done::Browse {
            generation,
            roots: false,
            answer: Ok(json!({"root": 0, "path": "www", "absolute": "/srv/www", "entries": []})),
        });
        a.key(key(KeyCode::Char('c')));
        assert!(a.picker.is_none());
        assert_eq!(
            a.form.as_ref().expect("form").fields[rf::ROOT].1,
            "/srv/www"
        );
    }

    #[test]
    fn the_route_form_cycles_choices_and_builds_a_static_route() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('n')));
        set_field(&mut a, 0, "docs");
        set_field(&mut a, 1, "docs.example");
        a.form.as_mut().expect("form").at = rf::ACTION;
        a.key(key(KeyCode::Right));
        assert_eq!(
            a.form.as_ref().expect("form").fields[rf::ACTION].1,
            "static"
        );
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("root"), "{}", a.status);
        set_field(&mut a, rf::ROOT, "/srv/www");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, base, .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        assert_eq!(base, Some(7));
        assert_eq!(
            new["routes"][1]["action"],
            json!({"type": "static", "root": "/srv/www"})
        );
        // Tall forms render in small terminals without losing the cursor.
        a.key(key(KeyCode::Char('n')));
        a.form.as_mut().expect("form").at = rf::HEADERS;
        let text = screen_text(&a, 80, 16);
        assert!(text.contains("Response headers"), "{text}");
    }

    #[test]
    fn a_basic_auth_password_is_masked_hashed_by_the_api_and_never_shown() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "basic_auth");
        a.key(key(KeyCode::Enter));
        let f = a.form.as_ref().expect("the basic auth form");
        assert!(matches!(
            f.kind,
            FormKind::Middleware {
                kind: MwKind::BasicAuth,
                ..
            }
        ));
        type_text(&mut a, "ops2");
        a.key(key(KeyCode::Tab));
        type_text(&mut a, "short");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("8 to 72"), "{}", a.status);
        type_text(&mut a, "-but-now-long");
        let f = a.form.as_ref().expect("form");
        assert!(
            f.fields.iter().all(|(_, v)| !v.contains("short")),
            "never in the fields"
        );
        let text = screen_text(&a, 100, 30);
        assert!(!text.contains("short") && text.contains("••••"), "{text}");
        a.key(key(KeyCode::Enter));
        let job = rx.try_recv().expect("a job");
        assert!(
            !format!("{job:?}").contains("short-but-now-long"),
            "not in Debug"
        );
        let Job::BasicAuth {
            route, password, ..
        } = job
        else {
            panic!("a hash request")
        };
        assert_eq!(route, "site");
        assert_eq!(password.0.as_str(), "short-but-now-long");
        let asked = a.asked.back().expect("the preview");
        assert_eq!(asked.follow, Some(Follow::Order("site".into())));
    }

    #[test]
    fn a_middleware_change_is_previewed_then_the_order_editor_follows() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('m')));
        a.key(key(KeyCode::Enter));
        let f = a.form.as_ref().expect("the rate limit form");
        assert!(matches!(
            f.kind,
            FormKind::Middleware {
                kind: MwKind::RateLimit,
                ..
            }
        ));
        set_field(&mut a, 0, "10");
        set_field(&mut a, 1, "20");
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        assert_eq!(
            new["routes"][0]["middlewares"]["rate_limit"],
            json!({"average": 10, "burst": 20})
        );
        a.done(Done::Preview {
            title: "t".into(),
            pending: Pending::Apply {
                document: new.clone(),
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        a.key(key(KeyCode::Char('y')));
        drain(&rx);
        a.done(Done::Changed(Ok(json!({"version": 8}))));
        let Ok(Job::Config(Then::Order(route))) = rx.try_recv() else {
            panic!("the order editor follows")
        };
        a.done(Done::Config(Then::Order(route), Ok((Some(8), new))));
        assert!(a.order.is_some());
        // Removing a middleware the route lacks is refused plainly.
        a.order = None;
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "cache");
        set_field(&mut a, 1, "yes");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("no cache"), "{}", a.status);
        assert!(a.form.is_some(), "the form stays open");
    }

    #[test]
    fn the_editor_never_sees_redacted_values_and_they_come_back() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('E')));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        assert_eq!(then, Then::Editor(Scope::Route("site".into())));
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        let shown = format!("{a:?} {:?}", a.edit);
        assert!(
            !shown.contains("SECRETHASH"),
            "Debug never prints the document: {shown}"
        );
        let req = a.edit.take().expect("an edit for the draw loop");
        assert!(!req.text.contains("SECRETHASH"), "redacted in the file");
        assert!(
            req.document.to_string().contains("SECRETHASH"),
            "the document has it"
        );
        assert!(!format!("{req:?}").contains("SECRETHASH"));
        // Unchanged: nothing to apply.
        let same = zeroize::Zeroizing::new(req.text.to_string());
        let EditRequest {
            scope,
            base,
            document,
            text,
            ..
        } = req;
        a.edited(
            EditRequest {
                scope: scope.clone(),
                base,
                document: document.clone(),
                text: text.clone(),
                meanwhile: None,
            },
            Ok(same),
        );
        assert!(a.status.contains("unchanged"));
        let changed = text.replace("a.example", "b.example");
        a.edited(
            EditRequest {
                scope: scope.clone(),
                base,
                document: document.clone(),
                text: text.clone(),
                meanwhile: None,
            },
            Ok(zeroize::Zeroizing::new(changed)),
        );
        let Ok(Job::PreviewChange { new, base, .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        assert_eq!(base, Some(7));
        assert_eq!(new["routes"][0]["hosts"], json!(["b.example"]));
        assert_eq!(
            new["routes"][0]["middlewares"]["basic_auth"][0]["hash"], "$2b$12$SECRETHASH",
            "restored from the running document"
        );
        a.edited(
            EditRequest {
                scope,
                base,
                document,
                text,
                meanwhile: None,
            },
            Ok(zeroize::Zeroizing::new("{ not json".into())),
        );
        assert!(a.status.contains("not JSON"));
        a.edited(
            EditRequest {
                scope: Scope::Whole,
                base: None,
                document: json!({}),
                text: zeroize::Zeroizing::new(String::new()),
                meanwhile: None,
            },
            Err("the editor ended with exit status: 1; nothing was changed".into()),
        );
        assert!(a.status.contains("nothing was changed"));
    }

    /// The route `site` open in the editor.
    fn in_the_editor() -> (App, mpsc::Receiver<Job>, EditRequest) {
        let (mut a, rx) = routes_loaded();
        let then = Then::Editor(Scope::Route("site".into()));
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        drain(&rx);
        let edit = a.edit.take().expect("an edit for the draw loop");
        (a, rx, edit)
    }

    #[test]
    fn a_text_with_a_mistake_can_be_edited_again() {
        let (mut a, rx, edit) = in_the_editor();
        let running = edit.text.clone();
        let typo = running.replace("\"a.example\"", "\"b.example\",,");
        a.edited(edit, Ok(zeroize::Zeroizing::new(typo.clone())));
        let text = screen_text(&a, 80, 24);
        assert!(
            text.contains("not JSON") && text.contains("Edit route site again?"),
            "{text}"
        );
        assert!(rx.try_recv().is_err(), "nothing is sent");
        // Enter goes back to the text as it was left.
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, typo);
        // Put back as it runs: nothing to apply.
        a.edited(edit, Ok(running));
        assert!(
            a.status.contains("unchanged") && a.confirm.is_none(),
            "{}",
            a.status
        );
        // Or it is let go.
        let (mut a, _rx, edit) = in_the_editor();
        a.edited(edit, Ok(zeroize::Zeroizing::new("{ not json".into())));
        a.key(key(KeyCode::Esc));
        assert!(a.edit.is_none() && a.confirm.is_none());
    }

    #[test]
    fn a_text_the_panel_refuses_can_be_edited_again() {
        let (mut a, rx, edit) = in_the_editor();
        let text = edit.text.replace("\"hosts\"", "\"hots\"");
        a.edited(edit, Ok(zeroize::Zeroizing::new(text.clone())));
        // The answer waits for what was opened meanwhile.
        a.key(key(KeyCode::Char('?')));
        previewed(&mut a, &rx, Err("not valid: unknown field `hots`".into()));
        assert!(a.confirm.is_none());
        a.key(key(KeyCode::Esc));
        a.tick(Instant::now());
        let shown = screen_text(&a, 60, 20);
        assert!(shown.contains("unknown field `hots`"), "{shown}");
        assert!(
            shown.contains("Edit  y") && !shown.contains("Apply"),
            "{shown}"
        );
        assert!(shown.contains("Tab and Enter choose"), "{shown}");
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, text);
        // One it takes is previewed as before.
        let text = text.replace("hots", "hosts").replace("a.ex", "b.ex");
        a.edited(edit, Ok(zeroize::Zeroizing::new(text)));
        previewed(&mut a, &rx, Ok(Vec::new()));
        let asked = a.confirm.as_ref().expect("the preview");
        assert!(matches!(asked.pending, Pending::Apply { .. }) && !a.confirm_apply);
    }

    /// The panel's answer to the text that was just sent.
    fn previewed(a: &mut App, rx: &mpsc::Receiver<Job>, changes: Result<Vec<Change>, String>) {
        let Ok(Job::PreviewChange { .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        a.done(preview_of("Apply?", changes));
    }

    /// Says yes to editing again, with version `base` running now.
    fn editor_again(
        a: &mut App,
        rx: &mpsc::Receiver<Job>,
        base: i64,
        running: Value,
    ) -> EditRequest {
        let shown = screen_text(a, 80, 24);
        assert!(shown.contains("Edit route site again?"), "{shown}");
        drain(rx);
        later(a);
        a.key(key(KeyCode::Enter));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        a.done(Done::Config(then, Ok((Some(base), running))));
        a.edit.take().expect("the editor again")
    }

    #[test]
    fn esc_on_the_preview_of_a_text_leads_back_to_it() {
        let (mut a, rx, edit) = in_the_editor();
        let text = edit.text.replace("a.example", "b.example");
        a.edited(edit, Ok(zeroize::Zeroizing::new(text.clone())));
        previewed(&mut a, &rx, Ok(Vec::new()));
        a.key(key(KeyCode::Esc));
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, text);
        // n drops the text.
        a.edited(edit, Ok(zeroize::Zeroizing::new(text)));
        previewed(&mut a, &rx, Ok(Vec::new()));
        a.key(key(KeyCode::Char('n')));
        assert!(a.confirm.is_none() && a.edit.is_none());
    }

    #[test]
    fn a_text_goes_on_top_of_a_version_that_came_first() {
        let (mut a, rx, edit) = in_the_editor();
        let text = edit.text.replace("a.example", "b.example");
        let send = |a: &mut App, edit| {
            a.edited(edit, Ok(zeroize::Zeroizing::new(text.clone())));
            previewed(a, &rx, Ok(Vec::new()));
            let shown = screen_text(a, 60, 20);
            a.key(key(KeyCode::Char('y')));
            a.done(Done::Changed(Err("HTTP 409: another version runs".into())));
            shown
        };
        send(&mut a, edit);
        // Another part changed: nothing of it is set back.
        let mut running = secret_document();
        running["upstreams"][0]["targets"][0]["address"] = json!("10.0.0.9:80");
        let edit = editor_again(&mut a, &rx, 8, running.clone());
        assert_eq!((edit.base, &edit.document), (Some(8), &running));
        assert_eq!(*edit.text, text);
        let shown = send(&mut a, edit);
        assert!(!shown.contains("changed route site"), "{shown}");
        // The same part changed: the preview says so.
        running["routes"][0]["path_prefix"] = json!("/shop");
        let edit = editor_again(&mut a, &rx, 9, running);
        let shown = send(&mut a, edit);
        assert!(shown.contains("Version 9 changed route site"), "{shown}");
    }

    #[test]
    fn a_text_is_kept_when_the_editor_fails_the_next_time() {
        let failed = "the editor ended with exit status 1; nothing was changed";
        let (mut a, rx, edit) = in_the_editor();
        let typo = edit.text.replace("\"a.example\"", "\"b.example\",,");
        a.edited(edit, Ok(zeroize::Zeroizing::new(typo.clone())));
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        a.edited(edit, Err(failed.into()));
        let shown = in_the_window(&a, 80, 24);
        assert!(shown.contains(failed), "{shown}");
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, typo);
        // The first time there is nothing of one's own in it.
        let (mut a, _rx, edit) = in_the_editor();
        a.edited(edit, Err(failed.into()));
        assert!(a.confirm.is_none());
        assert_eq!(a.status, failed);
    }

    #[test]
    fn a_text_that_could_not_be_sent_can_be_edited_again() {
        let (mut a, rx, edit) = in_the_editor();
        while a.send(Job::Me) {}
        let text = edit.text.replace("a.example", "b.example");
        a.edited(edit, Ok(zeroize::Zeroizing::new(text.clone())));
        assert!(a.status.contains("busy"), "{}", a.status);
        // Nor is it lost when the queue is still full.
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("busy"), "{}", a.status);
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, text);
    }

    #[test]
    fn export_writes_no_secret_and_import_restores_and_previews() {
        let (mut a, rx) = app();
        let dir = temp_dir();
        let file = dir.join("gw.json");
        a.run(Command::ExportConfig);
        type_text(&mut a, &file.display().to_string());
        a.key(key(KeyCode::Enter));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("SECRETHASH") && text.contains(build::REDACTED));
        assert!(a.status.contains("exported version 7"), "{}", a.status);
        assert!(a.status.contains("basic-auth hashes"), "{}", a.status);
        assert!(a.status.contains("keys of list addresses"), "{}", a.status);
        // A second export never overwrites.
        a.done(Done::Config(
            Then::Export(file.clone()),
            Ok((Some(7), secret_document())),
        ));
        assert!(a.status.contains("exists"), "{}", a.status);
        // Importing the export changes nothing; an edited copy is previewed.
        a.done(Done::Config(
            Then::Import(file.clone()),
            Ok((Some(7), secret_document())),
        ));
        assert!(a.status.contains("nothing to import"), "{}", a.status);
        let edited = dir.join("edited.json");
        std::fs::write(&edited, text.replace("10.0.0.2:80", "10.0.0.3:80")).unwrap();
        a.run(Command::ImportConfig);
        type_text(&mut a, &edited.display().to_string());
        a.key(key(KeyCode::Enter));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        let Ok(Job::PreviewChange { new, base, .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        assert_eq!(base, Some(7));
        assert_eq!(new["upstreams"][1]["targets"][0]["address"], "10.0.0.3:80");
        assert_eq!(
            new["routes"][0]["middlewares"]["basic_auth"][0]["hash"],
            "$2b$12$SECRETHASH"
        );
        // Nothing is said to be missing where nothing is.
        a.done(Done::Config(
            Then::Export(dir.join("plain.json")),
            Ok((
                Some(8),
                json!({"version": 1, "listeners": [{"name": "web"}]}),
            )),
        ));
        assert!(a.status.contains("exported version 8"), "{}", a.status);
        assert!(!a.status.contains("left out"), "{}", a.status);
        // The hashes of API keys are among what is.
        let keys =
            json!({"consumers": [{"id": "shop", "api_keys": [{"id": "k1", "hash": "abc"}]}]});
        a.done(Done::Config(
            Then::Export(dir.join("keys.json")),
            Ok((Some(9), json!({"version": 1, "api_gateway": keys}))),
        ));
        assert!(a.status.contains("API key hashes"), "{}", a.status);
        std::fs::remove_dir_all(&dir).unwrap();
        a.run(Command::ExportConfig);
        type_text(&mut a, "relative.json");
        a.key(key(KeyCode::Enter));
        assert!(a.status.contains("absolute"));
    }

    fn upstreams_loaded() -> (App, mpsc::Receiver<Job>) {
        let (mut a, rx) = app();
        a.go(Screen::Upstreams);
        fetched(
            &mut a,
            Screen::Upstreams,
            json!({"upstreams": [{"id": "app", "targets": [{"address": "10.0.0.1:80", "healthy": true}]},
                                 {"id": "free", "targets": [{"address": "10.0.0.2:80", "healthy": true}]}]}),
        );
        (a, rx)
    }

    #[test]
    fn upstreams_are_created_edited_and_deleted_only_when_unused() {
        let (mut a, rx) = upstreams_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('d')));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        assert_eq!(then, Then::UpstreamDelete("app".into()));
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        assert!(a.status.contains("route site"), "{}", a.status);
        assert!(rx.try_recv().is_err(), "refused before any request");
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('d')));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        assert!(matches!(rx.try_recv(), Ok(Job::PreviewChange { .. })));
        a.key(key(KeyCode::Char('e')));
        let Ok(Job::Config(then)) = rx.try_recv() else {
            panic!("the configuration first")
        };
        a.done(Done::Config(then, Ok((Some(7), secret_document()))));
        let f = a.form.as_ref().expect("the upstream form");
        assert_eq!(f.fields[0].1, "free");
        a.form.as_mut().expect("form").at = 3;
        a.key(key(KeyCode::Right));
        assert_eq!(
            a.form.as_ref().expect("form").fields[3].1,
            "least_connections"
        );
        a.key(key(KeyCode::Enter));
        let Ok(Job::PreviewChange { new, note, .. }) = rx.try_recv() else {
            panic!("a preview")
        };
        assert_eq!(new["upstreams"][1]["balancing"], "least_connections");
        assert_eq!(note, "terminal: edit upstream free");
    }

    #[test]
    fn a_canary_step_is_planned_by_the_api() {
        let (mut a, rx) = upstreams_loaded();
        drain(&rx);
        a.key(key(KeyCode::Char('c')));
        set_field(&mut a, 2, "10.0.0.9:80");
        a.key(key(KeyCode::Enter));
        let Ok(Job::Plan {
            path, body, note, ..
        }) = rx.try_recv()
        else {
            panic!("a rollout plan")
        };
        assert_eq!(path, "/api/v1/rollouts/plan");
        assert_eq!(
            body,
            json!({"upstream": "app", "canary": ["10.0.0.9:80"], "percent": 10})
        );
        assert_eq!(note, "terminal: rollout set on app (10%)");
    }

    #[test]
    fn the_migration_assistant_reads_a_local_file() {
        let (mut a, rx) = app();
        a.run(Command::Migrate);
        a.key(key(KeyCode::Right));
        assert_eq!(a.form.as_ref().expect("form").fields[0].1, "traefik");
        set_field(&mut a, 1, "/etc/traefik/dynamic.yml");
        a.key(key(KeyCode::Enter));
        let Ok(Job::Migrate(m)) = rx.try_recv() else {
            panic!("a migration")
        };
        assert_eq!(m.source, "traefik");
        assert_eq!(m.file, std::path::PathBuf::from("/etc/traefik/dynamic.yml"));
    }

    #[test]
    fn sites_are_created_uploaded_after_a_confirmation_and_deleted() {
        let (mut a, rx) = app();
        a.go(Screen::Sites);
        fetched(&mut a, Screen::Sites, sites_answer());
        drain(&rx);
        a.key(key(KeyCode::Char('c')));
        type_text(&mut a, "blog");
        a.key(key(KeyCode::Enter));
        let Ok(Job::Call {
            method, path, body, ..
        }) = rx.try_recv()
        else {
            panic!("a create call")
        };
        assert_eq!((method, path.as_str()), (Method::POST, "/api/v1/sites"));
        assert_eq!(body, Some(json!({"name": "blog"})));
        // Upload: the archive is checked and its size shown before y.
        let dir = temp_dir();
        let zip = dir.join("site.zip");
        std::fs::write(&zip, vec![0u8; 2048]).unwrap();
        a.key(key(KeyCode::Char('u')));
        assert_eq!(
            a.form.as_ref().expect("form").fields[0].1,
            "docs",
            "the selected site"
        );
        set_field(&mut a, 1, &dir.join("missing.zip").display().to_string());
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_some() && a.confirm.is_none());
        set_field(&mut a, 1, &zip.display().to_string());
        a.key(key(KeyCode::Enter));
        let c = a.confirm.as_ref().expect("a confirmation");
        assert!(c.lines[0].contains("2048 bytes"), "{:?}", c.lines);
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Upload { site, path }) = rx.try_recv() else {
            panic!("an upload")
        };
        assert_eq!((site.as_str(), path), ("docs", zip.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
        // Delete the selected release, after a confirmation.
        a.key(key(KeyCode::Char('x')));
        let c = a.confirm.as_ref().expect("a confirmation");
        assert!(c.title.contains("20261216-2"));
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Call { method, path, .. }) = rx.try_recv() else {
            panic!("a delete call")
        };
        assert_eq!(method, Method::DELETE);
        assert_eq!(path, "/api/v1/sites/docs/releases/20261216-2");
    }

    #[test]
    fn an_invite_code_is_shown_once_and_nodes_are_removed_after_a_yes() {
        let (mut a, rx) = app();
        a.go(Screen::Nodes);
        fetched(&mut a, Screen::Nodes, nodes_answer());
        drain(&rx);
        a.key(key(KeyCode::Char('i')));
        type_text(&mut a, "edge-9");
        a.key(key(KeyCode::Tab));
        type_text(&mut a, "10.0.0.9:9901");
        a.key(key(KeyCode::Enter));
        let Ok(Job::Invite { body, panel }) = rx.try_recv() else {
            panic!("an invite")
        };
        assert_eq!(body, json!({"name": "edge-9", "address": "10.0.0.9:9901"}));
        assert_eq!(panel, "http://127.0.0.1:9443");
        a.done(Done::Show(Ok(Viewer {
            title: "Invite".into(),
            lines: build::invite_view(
                &json!({"name": "edge-9", "code": "ONE-TIME-CODE", "expires_at": 1}),
                &panel,
            ),
            scroll: 0,
        })));
        assert!(screen_text(&a, 100, 30).contains("ONE-TIME-CODE"));
        a.key(key(KeyCode::Esc));
        assert!(
            !screen_text(&a, 100, 30).contains("ONE-TIME-CODE"),
            "gone once closed"
        );
        // The API's refusal (API tokens may not invite) is shown plainly.
        a.done(Done::Show(Err(
            "not allowed with this token: API tokens cannot do this; sign in".into(),
        )));
        assert!(a.status.contains("API tokens cannot"));
        // x on the invite row withdraws it, after a yes.
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('x')));
        assert!(
            a.confirm
                .as_ref()
                .expect("confirm")
                .title
                .contains("Withdraw the invite for edge-3")
        );
        a.key(key(KeyCode::Char('y')));
        let Ok(Job::Call { method, path, .. }) = rx.try_recv() else {
            panic!("a delete call")
        };
        assert_eq!(
            (method, path.as_str()),
            (Method::DELETE, "/api/v1/nodes/edge-3")
        );
    }

    #[test]
    fn the_palette_scrolls_to_the_selected_command() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Char(':')));
        for _ in 0..40 {
            a.key(key(KeyCode::Down));
        }
        let sel = a.palette.as_ref().expect("palette").1;
        let name = &commands()[sel].0;
        let text = screen_text(&a, 100, 30);
        assert!(text.contains(name.as_str()), "{name} in {text}");
        assert!(window(0, 3, 10) == 0 && window(39, 40, 10) == 30 && window(5, 40, 10) == 0);
    }

    // ---- interaction: forms, dialogs, mouse, palette (TUI redesign) ----

    fn routes_app() -> (App, mpsc::Receiver<Job>) {
        let (mut a, rx) = app();
        a.go(Screen::Routes);
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 7, "document": sample_document()}),
        );
        drain(&rx);
        (a, rx)
    }

    fn draw_at(a: &App, w: u16, h: u16) -> ratatui::buffer::Buffer {
        let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        t.draw(|f| a.draw(f)).unwrap();
        t.backend().buffer().clone()
    }

    fn find(b: &ratatui::buffer::Buffer, needle: &str) -> Option<(u16, u16)> {
        for y in 0..b.area.height {
            let line: String = (0..b.area.width)
                .map(|x| b[(x, y)].symbol().to_string())
                .collect();
            if let Some(i) = line.find(needle) {
                let x = line[..i].chars().count();
                return Some((u16::try_from(x).unwrap(), y));
            }
        }
        None
    }

    #[test]
    fn a_field_edits_at_the_cursor_with_words_home_end_and_cuts() {
        let (mut a, _rx) = routes_app();
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "exmple.com");
        for _ in 0..8 {
            a.key(key(KeyCode::Left));
        }
        type_text(&mut a, "a");
        a.key(key(KeyCode::Home));
        type_text(&mut a, "www.");
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "www.example.com");
        a.key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "example.com");
        a.key(key(KeyCode::End));
        a.key(KeyEvent::new(KeyCode::Left, KeyModifiers::CONTROL));
        a.key(key(KeyCode::Delete));
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "example.om");
        a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "om");
        // Choice fields: ←→ choose, Space flips yes/no.
        a.form.as_mut().unwrap().focus(HTTPS_FIELD);
        a.key(key(KeyCode::Char(' ')));
        let https = &a.form.as_ref().unwrap().fields[HTTPS_FIELD];
        assert_eq!(*https, (df::HTTPS, "no".into()));
        // q and digits are text in a field, never a quit or a screen.
        a.key(key(KeyCode::Tab));
        assert!(!a.key(key(KeyCode::Char('q'))));
        assert_eq!(a.screen, Screen::Routes);
    }

    #[test]
    fn a_refused_preview_or_apply_brings_the_form_back_as_typed() {
        let (mut a, rx) = routes_app();
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "shop.example");
        fill(a.form.as_mut().expect("the form"), df::TARGET, "3000");
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_none());
        assert!(matches!(rx.try_recv(), Ok(Job::PlanDomain(_))));
        // The API refuses: the form is back with what was typed and why.
        a.done(Done::Preview {
            title: "Add?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: String::new(),
            },
            base: Some(7),
            changes: Err("the configuration has no HTTPS listener (HTTP 400)".into()),
            notes: Vec::new(),
        });
        let f = a.form.as_ref().expect("the form is back");
        assert_eq!(f.fields[0].1, "shop.example");
        assert!(f.error.as_deref().unwrap().contains("HTTPS listener"));
        // Again; this time the preview opens, and Esc goes back to the form.
        a.key(key(KeyCode::Enter));
        a.done(Done::Preview {
            title: "Add?".into(),
            pending: Pending::Apply {
                document: json!({"x": 1}),
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        assert!(a.confirm.is_some() && a.form.is_none());
        a.key(key(KeyCode::Esc));
        assert_eq!(a.form.as_ref().expect("back").fields[0].1, "shop.example");
        // Applied, but another client changed the configuration first.
        a.key(key(KeyCode::Enter));
        drain(&rx);
        a.done(Done::Preview {
            title: "Add?".into(),
            pending: Pending::Apply {
                document: json!({"x": 1}),
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Apply { base: Some(7), .. })
        ));
        a.done(Done::Changed(Err(
            "the configuration changed: running version is 8 (HTTP 409)".into(),
        )));
        let f = a.form.as_ref().expect("kept after a conflict");
        assert_eq!(f.fields[0].1, "shop.example");
        assert!(
            f.error.as_deref().unwrap().contains("another client"),
            "{:?}",
            f.error
        );
        // And a success closes it for good.
        a.key(key(KeyCode::Enter));
        a.done(Done::Changed(Ok(json!({"version": 9}))));
        assert!(a.form.is_none() && a.parked.typed.is_none());
        a.key(key(KeyCode::Char('n')));
        assert!(
            a.form.is_some(),
            "n opens the new-route form, no stale form"
        );
    }

    /// Lets the moment pass in which a key is not taken as an answer.
    fn later(a: &mut App) {
        a.stray = a.stray.and_then(|t| t.checked_sub(WORD));
        a.answered = a
            .answered
            .and_then(|(code, t)| Some((code, t.checked_sub(WORD)?)));
        a.clicked = a
            .clicked
            .and_then(|(layer, t)| Some((layer, t.checked_sub(WORD)?)));
    }

    /// The preview of a change, or why there is none.
    fn preview_of(title: &str, changes: Result<Vec<Change>, String>) -> Done {
        Done::Preview {
            title: title.into(),
            pending: Pending::Apply {
                document: json!({"named": title}),
                note: "n".into(),
            },
            base: Some(7),
            changes,
            notes: Vec::new(),
        }
    }

    /// Sends the domain wizard with `domain` in it.
    fn send_domain(a: &mut App, domain: &str) {
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_mut().expect("the domain wizard");
        fill(f, df::DOMAIN, domain);
        fill(f, df::TARGET, "3000");
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_none(), "{}", a.status);
    }

    /// Exports the running configuration to a file in `dir`.
    fn exported(a: &mut App, dir: &std::path::Path) {
        a.run(Command::ExportConfig);
        let file = dir.join("export.json");
        set_field(a, 0, &file.to_string_lossy());
        a.key(key(KeyCode::Enter));
        a.done(Done::Config(
            Then::Export(file),
            Ok((Some(7), json!({"version": 1}))),
        ));
        assert!(a.status.contains("exported"), "{}", a.status);
    }

    #[test]
    fn a_refused_domain_comes_back_and_not_an_earlier_form() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        let dir = temp_dir();
        exported(&mut a, &dir);
        std::fs::remove_dir_all(&dir).unwrap();
        send_domain(&mut a, "shop.example");
        a.done(preview_of("t", Err("refused".into())));
        let f = a.form.as_ref().expect("the form comes back");
        assert_eq!(f.title, "Add a domain");
        assert_eq!(f.fields[0].1, "shop.example");
    }

    #[test]
    fn nothing_leads_back_to_the_form_of_an_export_that_worked() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        let dir = temp_dir();
        exported(&mut a, &dir);
        std::fs::remove_dir_all(&dir).unwrap();
        // A row read and closed.
        a.show_row();
        a.key(key(KeyCode::Esc));
        assert!(a.form.is_none(), "{}", a.status);
        // A rollback looked at and left.
        a.run(Command::Undo);
        a.done(rollback_preview());
        a.key(key(KeyCode::Esc));
        assert!(a.form.is_none(), "{}", a.status);
    }

    #[test]
    fn a_file_form_comes_back_when_its_file_was_refused() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        let dir = temp_dir();
        let file = dir.join("there.json");
        std::fs::write(&file, "{").unwrap();
        let running = || Ok((Some(7), json!({"version": 1})));
        for (command, then) in [
            (Command::ExportConfig, Then::Export(file.clone())),
            (Command::ImportConfig, Then::Import(file.clone())),
        ] {
            // The file is there already, or holds no configuration; and
            // the running one cannot be read.
            for answer in [running(), Err("unreachable".to_owned())] {
                a.run(command.clone());
                set_field(&mut a, 0, &file.to_string_lossy());
                a.key(key(KeyCode::Enter));
                a.done(Done::Config(then.clone(), answer));
                let f = a.form.take().expect("the form comes back");
                assert_eq!(f.fields[0].1, file.to_string_lossy());
                assert_eq!(f.error, Some(a.status.clone()));
            }
        }
        // Read, and refused by the panel.
        std::fs::write(&file, r#"{"version": 1, "routes": []}"#).unwrap();
        a.run(Command::ImportConfig);
        set_field(&mut a, 0, &file.to_string_lossy());
        a.key(key(KeyCode::Enter));
        a.done(Done::Config(Then::Import(file.clone()), running()));
        assert!(a.form.is_none(), "{}", a.status);
        a.done(preview_of("Import?", Err("not valid".into())));
        let f = a.form.take().expect("the form comes back");
        assert_eq!(f.fields[0].1, file.to_string_lossy());
        // Nothing to import: done with it.
        std::fs::write(&file, r#"{"version": 1}"#).unwrap();
        a.run(Command::ImportConfig);
        set_field(&mut a, 0, &file.to_string_lossy());
        a.key(key(KeyCode::Enter));
        a.done(Done::Config(Then::Import(file), running()));
        std::fs::remove_dir_all(&dir).unwrap();
        a.show_row();
        a.key(key(KeyCode::Esc));
        assert!(a.form.is_none(), "{}", a.status);
    }

    #[test]
    fn a_refused_export_comes_back_after_what_is_in_front() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        let dir = temp_dir();
        let file = dir.join("there.json");
        std::fs::write(&file, "{").unwrap();
        a.run(Command::ExportConfig);
        set_field(&mut a, 0, &file.to_string_lossy());
        a.key(key(KeyCode::Enter));
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "shop.example");
        a.done(Done::Config(
            Then::Export(file.clone()),
            Ok((Some(7), json!({"version": 1}))),
        ));
        std::fs::remove_dir_all(&dir).unwrap();
        // It says so at once, and leaves the other form alone.
        assert!(a.status.contains("exists"), "{}", a.status);
        a.tick(Instant::now());
        let f = a.form.as_ref().expect("the form in front");
        assert_eq!(f.fields[0].1, "shop.example");
        a.key(key(KeyCode::Esc));
        a.tick(Instant::now());
        let f = a.form.as_ref().expect("the form of the export");
        assert_eq!(f.fields[0].1, file.to_string_lossy());
        assert!(f.error.as_ref().is_some_and(|e| e.contains("exists")));
    }

    #[test]
    fn what_follows_a_change_waits_for_that_change() {
        let address = |scheme: &str| {
            let url = format!("{scheme}://shop.example/");
            site_plan(&json!({"url": url, "names": ["shop.example"]}))
        };
        // A rollback is answered while the plan of a domain waits for its
        // own answer.
        for scheme in ["http", "https"] {
            let (mut a, _rx) = routes_loaded();
            a.run(Command::Undo);
            send_domain(&mut a, "shop.example");
            a.done(rollback_preview());
            a.done(address(scheme));
            a.key(key(KeyCode::Char('y')));
            a.tick(Instant::now());
            later(&mut a);
            a.key(key(KeyCode::Char('y')));
            a.done(Done::Changed(Ok(json!({"version": 4}))));
            assert_eq!(a.status, "applied; running version 4");
            a.done(Done::Changed(Err("HTTP 409: reload".into())));
            assert!(a.arriving.is_none());
            assert!(!a.status.contains("shop.example"), "{}", a.status);
            let f = a.form.as_ref().expect("the wizard comes back");
            assert_eq!(f.fields[0].1, "shop.example");
        }
        // The other way round it is said, once its own change is there.
        let (mut a, _rx) = routes_loaded();
        send_domain(&mut a, "shop.example");
        a.run(Command::Undo);
        a.done(address("http"));
        a.key(key(KeyCode::Char('y')));
        a.done(rollback_preview());
        a.done(Done::Changed(Ok(json!({"version": 4}))));
        assert!(a.status.contains("The gateway serves"), "{}", a.status);
        // The step after a middleware waits for that middleware.
        let (mut a, rx) = routes_loaded();
        a.run(Command::Undo);
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "compress");
        a.key(key(KeyCode::Enter));
        a.done(rollback_preview());
        a.done(preview_of("Compress?", Ok(Vec::new())));
        a.key(key(KeyCode::Char('y')));
        a.tick(Instant::now());
        later(&mut a);
        a.key(key(KeyCode::Char('y')));
        drain(&rx);
        let order_opens = || {
            let order = |j| matches!(j, Job::Config(Then::Order(_)));
            rx.try_iter().any(order)
        };
        a.done(Done::Changed(Ok(json!({"version": 4}))));
        assert!(!order_opens(), "{}", a.status);
        a.done(Done::Changed(Ok(json!({"version": 5}))));
        assert!(order_opens(), "{}", a.status);
    }

    #[test]
    fn every_answer_finds_the_form_it_was_asked_from() {
        let (mut a, _rx) = routes_loaded();
        send_domain(&mut a, "one.example");
        a.run(Command::Undo);
        send_domain(&mut a, "two.example");
        let typed = |a: &App| a.form.as_ref().map(|f| f.fields[0].1.clone());
        // A screen that is read meanwhile takes no form.
        let doc = json!({"version": 7, "document": secret_document()});
        fetched(&mut a, Screen::Routes, doc);
        a.done(preview_of("one", Err("refused".into())));
        assert_eq!(typed(&a).as_deref(), Some("one.example"));
        a.key(key(KeyCode::Esc));
        // The undo was asked from no form.
        a.done(rollback_preview());
        a.key(key(KeyCode::Esc));
        assert_eq!(typed(&a), None);
        later(&mut a);
        a.done(preview_of("two", Ok(Vec::new())));
        a.key(key(KeyCode::Esc));
        assert_eq!(typed(&a).as_deref(), Some("two.example"));
        // Left for good, it does not come back with another change.
        a.key(key(KeyCode::Esc));
        a.run(Command::Undo);
        a.done(rollback_preview());
        a.key(key(KeyCode::Char('y')));
        a.done(Done::Changed(Err("refused".into())));
        assert_eq!(typed(&a), None);
        // Confirmed, but there is no room for the job.
        send_domain(&mut a, "three.example");
        a.done(preview_of("three", Ok(Vec::new())));
        while a.send(Job::Me) {}
        a.key(key(KeyCode::Char('y')));
        assert_eq!(typed(&a).as_deref(), Some("three.example"));
        assert_eq!(a.status, "busy; try again");
    }

    #[test]
    fn a_preview_that_arrives_while_typing_is_not_applied_by_a_letter() {
        let (mut a, rx) = routes_loaded();
        let applied = |rx: &mpsc::Receiver<Job>| {
            rx.try_iter().find_map(|j| match j {
                Job::Apply { document, .. } => Some(document["named"].clone()),
                _ => None,
            })
        };
        send_domain(&mut a, "shop.example");
        a.key(key(KeyCode::Char('/')));
        type_text(&mut a, "m");
        a.done(preview_of("shop", Ok(Vec::new())));
        type_text(&mut a, "y-app");
        assert_eq!(applied(&rx), None, "typed for the filter: {}", a.status);
        assert_eq!(a.filter, "my-app");
        assert!(screen_text(&a, 80, 24).contains("then the answer opens"));
        // It opens when the filter is left, and answers as always.
        a.key(key(KeyCode::Enter));
        a.tick(Instant::now());
        assert!(a.confirm.is_some());
        a.key(key(KeyCode::Char('y')));
        assert_eq!(applied(&rx), Some(json!("shop")));
        a.done(Done::Changed(Ok(json!({"version": 8}))));

        // The same in a form, which it neither covers nor replaces.
        send_domain(&mut a, "shop.example");
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "m");
        a.done(preview_of("shop", Ok(Vec::new())));
        type_text(&mut a, "y.example");
        assert_eq!(applied(&rx), None);
        assert_eq!(a.form.as_ref().expect("open").fields[0].1, "my.example");
        a.tick(Instant::now());
        assert!(a.confirm.is_none(), "the form is still open");
        assert!(screen_text(&a, 80, 24).contains("the panel's answer is here"));
        a.key(key(KeyCode::Esc));
        a.tick(Instant::now());
        assert!(a.confirm.is_some());
    }

    #[test]
    fn one_answer_is_for_one_question() {
        let applied = |rx: &mpsc::Receiver<Job>| {
            rx.try_iter()
                .filter_map(|j| match j {
                    Job::Apply { document, .. } => Some(document["named"].clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let two = || {
            let (mut a, rx) = routes_loaded();
            a.run(Command::Undo);
            a.run(Command::Undo);
            a.done(preview_of("one", Ok(Vec::new())));
            (a, rx)
        };
        // Pressed twice, or held down; the second question is there already
        // or comes right after the answer.
        let codes = [
            KeyCode::Char('y'),
            KeyCode::Char('n'),
            KeyCode::Enter,
            KeyCode::Esc,
        ];
        for (code, waits) in codes.into_iter().flat_map(|c| [(c, true), (c, false)]) {
            let (mut a, rx) = two();
            let mut second = Some(preview_of("two", Ok(Vec::new())));
            if waits {
                a.done(second.take().expect("once"));
            }
            a.key(key(code));
            if let Some(second) = second {
                a.done(second);
            }
            for _ in 0..40 {
                a.tick(Instant::now());
                a.key(key(code));
            }
            let yes = code == KeyCode::Char('y');
            assert_eq!(applied(&rx), if yes { vec!["one"] } else { vec![] });
            let asked = a.confirm.as_ref().expect("the second one");
            assert!(asked.title.starts_with("two"), "{}", asked.title);
            // A moment later it is an answer again.
            later(&mut a);
            a.key(key(code));
            assert!(a.confirm.is_none());
            assert_eq!(applied(&rx), if yes { vec!["two"] } else { vec![] });
        }
        // A double click.
        let (mut a, rx) = two();
        a.done(preview_of("two", Ok(Vec::new())));
        for _ in 0..2 {
            let (x, y) = find(&draw_at(&a, 80, 24), "Apply  y").expect("an Apply button");
            click(&mut a, x + 1, y);
            a.tick(Instant::now());
        }
        assert_eq!(applied(&rx), ["one"]);
        assert!(a.confirm.is_some(), "{}", a.status);
        later(&mut a);
        let (x, y) = find(&draw_at(&a, 80, 24), "Apply  y").expect("an Apply button");
        click(&mut a, x + 1, y);
        assert_eq!(applied(&rx), ["two"]);
        // Nor is the second y typed into the form that a refusal brings
        // back meanwhile.
        let (mut a, _rx) = routes_loaded();
        send_domain(&mut a, "shop.example");
        a.done(preview_of("t", Ok(Vec::new())));
        a.key(key(KeyCode::Char('y')));
        a.done(Done::Changed(Err("HTTP 409: reload".into())));
        a.key(key(KeyCode::Char('y')));
        let f = a.form.as_ref().expect("the form is back");
        let typed = |label| f.fields.iter().find(|x| x.0 == label).map(|x| x.1.as_str());
        assert_eq!(typed(df::DOMAIN), Some("shop.example"));
        assert_eq!(typed(df::TARGET), Some("3000"));
        type_text(&mut a, "app.example");
        assert_eq!(a.form.as_ref().expect("open").fields[0].1, "app.example");
    }

    #[test]
    fn a_double_click_answers_no_question_that_came_up_under_it() {
        let applied = |rx: &mpsc::Receiver<Job>| {
            let apply = |j| matches!(j, Job::Apply { .. });
            rx.try_iter().any(apply)
        };
        // The preview's buttons come up where the form had its own.
        let (mut a, rx) = routes_loaded();
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "compress");
        let (x, y) = find(&draw_at(&a, 80, 24), "Preview  Enter").expect("the button");
        click(&mut a, x + 4, y);
        assert!(a.form.is_none(), "{}", a.status);
        a.done(preview_of("Compress?", Ok(Vec::new())));
        let (at, row) = find(&draw_at(&a, 80, 24), "Apply  y").expect("an Apply button");
        assert_eq!(row, y);
        assert!((at..at + 8).contains(&(x + 4)));
        click(&mut a, x + 4, y);
        assert!(!applied(&rx) && a.confirm.is_some(), "{}", a.status);
        later(&mut a);
        click(&mut a, x + 4, y);
        assert!(applied(&rx) && a.confirm.is_none(), "{}", a.status);
    }

    #[test]
    fn a_second_preview_waits_for_the_answer_to_the_first() {
        let (mut a, rx) = routes_loaded();
        send_domain(&mut a, "one.example");
        send_domain(&mut a, "two.example");
        drain(&rx);
        a.done(preview_of("one", Ok(Vec::new())));
        a.done(preview_of("two", Ok(Vec::new())));
        // Read and answered: the first, not the one that came meanwhile.
        a.key(key(KeyCode::Char('y')));
        assert!(matches!(
            rx.try_recv(),
            Ok(Job::Apply { document, .. }) if document["named"] == "one"
        ));
        a.tick(Instant::now());
        let c = a.confirm.as_ref().expect("the second one");
        assert!(c.title.starts_with("two"), "{}", c.title);
        a.key(key(KeyCode::Esc));
        assert_eq!(
            a.form.as_ref().expect("its form").fields[0].1,
            "two.example"
        );
    }

    #[test]
    fn enter_on_cancel_keeps_what_was_typed_as_esc_does() {
        // A form.
        let (mut a, _rx) = routes_loaded();
        send_domain(&mut a, "shop.example");
        a.done(preview_of("t", Ok(Vec::new())));
        assert!(screen_text(&a, 80, 24).contains("▸ Cancel"));
        a.key(key(KeyCode::Enter));
        let f = a.form.as_ref().expect("back to the form");
        assert_eq!(f.fields[0].1, "shop.example");
        // A text.
        let (mut a, rx, edit) = in_the_editor();
        let text = edit.text.replace("a.example", "b.example");
        a.edited(edit, Ok(zeroize::Zeroizing::new(text.clone())));
        previewed(&mut a, &rx, Ok(Vec::new()));
        a.key(key(KeyCode::Enter));
        let edit = editor_again(&mut a, &rx, 7, secret_document());
        assert_eq!(*edit.text, text);
        // An order.
        let (mut a, _rx) = app();
        a.go(Screen::Routes);
        let doc = json!({"version": 3, "document": order_document()});
        fetched(&mut a, Screen::Routes, doc);
        a.key(key(KeyCode::Char('o')));
        a.key(key(KeyCode::Char('J')));
        let moved = a.order.as_ref().expect("the order").rows.clone();
        a.key(key(KeyCode::Enter));
        a.done(preview_of("t", Ok(Vec::new())));
        assert!(a.order.is_none());
        a.key(key(KeyCode::Enter));
        assert_eq!(a.order.as_ref().expect("back to the order").rows, moved);
    }

    #[test]
    fn a_word_begun_as_the_preview_opens_is_no_answer() {
        let (mut a, rx) = routes_loaded();
        drain(&rx);
        for word in [
            "/my-app", "/company", "/yy", ":type", "/n", ":new", "/shop", "quit",
        ] {
            send_domain(&mut a, "shop.example");
            a.done(preview_of("t", Ok(Vec::new())));
            drain(&rx);
            type_text(&mut a, word);
            a.key(key(KeyCode::Enter));
            assert!(rx.try_recv().is_err(), "{word}: {}", a.status);
            assert!(a.confirm.is_some(), "{word}: {}", a.status);
            // Nor is what it was typed in lost.
            a.key(key(KeyCode::Esc));
            assert!(a.confirm.is_none());
            let f = a.form.take().unwrap_or_else(|| panic!("{word}: the form"));
            assert_eq!(f.fields[0].1, "shop.example");
        }
        // The same for a text that may be edited again.
        for word in ["/n", "/company", "quit"] {
            let (mut a, _rx, edit) = in_the_editor();
            a.edited(edit, Ok(zeroize::Zeroizing::new("{ not json".into())));
            type_text(&mut a, word);
            a.key(key(KeyCode::Enter));
            assert!(a.confirm.is_some(), "{word}: {}", a.status);
        }
        // Pressed for itself it is one: alone, a moment after a slip, or as
        // a button.
        let applies = |a: &mut App, press: &dyn Fn(&mut App)| {
            a.done(preview_of("t", Ok(Vec::new())));
            press(a);
            assert!(matches!(rx.try_recv(), Ok(Job::Apply { .. })));
            a.done(Done::Changed(Ok(json!({"version": 8}))));
        };
        applies(&mut a, &|a| {
            a.key(key(KeyCode::Char('y')));
        });
        applies(&mut a, &|a| {
            a.key(key(KeyCode::Char('t')));
            a.stray = a.stray.and_then(|t| t.checked_sub(WORD));
            a.key(key(KeyCode::Char('y')));
        });
        applies(&mut a, &|a| {
            a.key(key(KeyCode::Char('t')));
            let (x, y) = find(&draw_at(a, 120, 40), "Apply  y").expect("an Apply button");
            click(a, x + 1, y);
        });
    }

    #[test]
    fn the_confirmation_has_buttons_and_ignores_keys_that_are_no_answer() {
        let (mut a, rx) = routes_app();
        a.done(Done::Preview {
            title: "Change?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        // Enter presses the focused button: Cancel when it opens.
        a.key(key(KeyCode::Char('d')));
        assert!(a.confirm.is_some(), "d is not an answer");
        later(&mut a);
        a.key(key(KeyCode::Tab));
        a.key(key(KeyCode::Enter));
        assert!(
            matches!(rx.try_recv(), Ok(Job::Apply { .. })),
            "Tab then Enter applies"
        );
        // A click on Apply applies; outside the dialog nothing happens.
        a.done(Done::Preview {
            title: "Change?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(vec![]),
            notes: Vec::new(),
        });
        let b = draw_at(&a, 120, 40);
        click(&mut a, 0, 0);
        assert!(a.confirm.is_some(), "no click-through");
        let (x, y) = find(&b, "Apply  y").expect("an Apply button");
        click(&mut a, x + 1, y);
        assert!(a.confirm.is_none());
        assert!(matches!(rx.try_recv(), Ok(Job::Apply { .. })));
    }

    #[test]
    fn the_mouse_focuses_fields_places_the_cursor_and_presses_buttons() {
        let (mut a, _rx) = routes_app();
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "example.com");
        let b = draw_at(&a, 120, 40);
        let (x, y) = find(&b, "HTTPS: yes or no").expect("the HTTPS field");
        click(&mut a, x, y + 1);
        assert_eq!(a.form.as_ref().unwrap().at, HTTPS_FIELD);
        // A click inside the first field's text puts the cursor there.
        let (x, y) = find(&b, "example.com").expect("the domain value");
        click(&mut a, x + 7, y);
        assert_eq!(a.form.as_ref().unwrap().at, 0);
        type_text(&mut a, "X");
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "exampleX.com");
        // The sidebar under the dialog does not get the click.
        let (sx, sy) = find(&b, "Overview").expect("sidebar");
        click(&mut a, sx, sy);
        assert_eq!(a.screen, Screen::Routes);
        assert!(a.form.is_some());
        // The wheel moves between fields; Cancel closes.
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(a.form.as_ref().unwrap().at, 1);
        let b = draw_at(&a, 120, 40);
        let (cx, cy) = find(&b, "Cancel  Esc").expect("Cancel");
        click(&mut a, cx + 1, cy);
        assert!(a.form.is_none());
    }

    #[test]
    fn ctrl_k_opens_a_fuzzy_palette_that_shows_keys_and_takes_clicks() {
        let (mut a, _rx) = routes_app();
        a.key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        assert!(a.palette.is_some());
        type_text(&mut a, "dmn");
        let m = palette_matches("dmn", None);
        assert_eq!(m[0].0, "Add a domain (wizard)");
        let text = screen_text(&a, 120, 40);
        assert!(text.contains("Add a domain (wizard)"), "{text}");
        a.key(key(KeyCode::Enter));
        assert_eq!(
            a.form.as_ref().map(|f| f.title.as_str()),
            Some("Add a domain")
        );
        a.key(key(KeyCode::Esc));
        // Clicks: one selects, a second on it runs.
        a.key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        type_text(&mut a, "go hist");
        let b = draw_at(&a, 120, 40);
        let (x, y) = find(&b, "Go to History").expect("entry");
        click(&mut a, x, y);
        click(&mut a, x, y);
        assert_eq!(a.screen, Screen::History);
        assert!(fuzzy("zzz", "Go to History").is_none());
        assert!(palette_matches("qqqq", None).is_empty());
    }

    /// Chosen in the palette, a command does not say where else to go: it
    /// goes there, and opens once the screen has what it needs.
    #[test]
    fn a_command_goes_to_its_own_screen() {
        let choose = |a: &mut App, what: &str| {
            a.key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
            type_text(a, what);
            a.key(key(KeyCode::Enter));
        };
        let empty = || json!({"document": {"version": 1}, "version": 1});
        let opened = |a: &App| a.form.as_ref().map(|f| f.title.clone());
        let (mut a, _rx) = app();
        choose(&mut a, "add a domain");
        assert_eq!((a.screen, opened(&a)), (Screen::Routes, None));
        // (Another screen's data is not what it waits for.)
        fetched(&mut a, Screen::Overview, json!({}));
        assert_eq!(opened(&a), None);
        fetched(&mut a, Screen::Routes, empty());
        assert_eq!(opened(&a).as_deref(), Some("Add a domain"));
        a.key(key(KeyCode::Esc));
        // Loaded already: at once, also with the key of an empty overview.
        a.go(Screen::Overview);
        a.key(key(KeyCode::Char('a')));
        assert_eq!(opened(&a).as_deref(), Some("Add a domain"));

        // Whoever goes on meanwhile is not interrupted by a form.
        let (mut a, _rx) = app();
        choose(&mut a, "add a domain");
        a.key(key(KeyCode::Down));
        fetched(&mut a, Screen::Routes, empty());
        assert_eq!(opened(&a), None);

        // One for a row says so there.
        choose(&mut a, "delete the selected upstream");
        assert_eq!((a.screen, opened(&a)), (Screen::Upstreams, None));
        assert_eq!(a.status, "select one here, then press d");

        // Every one that has a screen gets there from another.
        for (name, c) in commands() {
            let Some((home, _)) = place(&c) else { continue };
            let (mut a, _rx) = app();
            assert!(!a.run(c.clone()), "{name}");
            assert_eq!(a.screen, home, "{name}");
            assert!(!shortcut(&c).is_empty(), "{name}");
        }
    }

    #[test]
    fn an_empty_gateway_says_what_to_do() {
        let (mut a, _rx) = app();
        fetched(&mut a, Screen::Overview, json!({"routes": 0}));
        let text = screen_text(&a, 80, 24);
        assert!(text.contains("No sites yet. Press a to add"), "{text}");
        fetched(&mut a, Screen::Overview, json!({"routes": 1}));
        assert!(!screen_text(&a, 80, 24).contains("No sites yet"));
    }

    /// The preview that leads to a site, by what a domain plan answers.
    fn site_plan(answer: &Value) -> Done {
        opening(Site::of(answer), preview_of("Add?", Ok(Vec::new())))
    }

    /// The last rows of a screen as running text, as it reads there.
    fn running(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn what_a_site_lacks_is_said_instead_of_that_it_can_be_visited() {
        const NO_DNS: &str = "shop.example has no address in DNS yet: add an A record";
        let plan = |url: &str, warnings: Value, local_only: bool| {
            site_plan(&json!({"url": url, "names": ["shop.example"],
                              "warnings": warnings, "local_only": local_only}))
        };
        let applied = |a: &mut App, plan: Done| {
            a.done(plan);
            a.key(key(KeyCode::Char('y')));
            a.done(Done::Changed(Ok(json!({"version": 2}))));
        };
        // Without HTTPS nothing is waited for.
        let (mut a, _rx) = app();
        applied(
            &mut a,
            plan("http://shop.example:8080/", json!([NO_DNS]), false),
        );
        assert!(
            a.status.contains("The gateway serves shop.example now.") && a.status.contains(NO_DNS),
            "{}",
            a.status
        );
        assert!(!a.status.contains("can be visited"), "{}", a.status);
        // With a certificate that was there before.
        let there = json!([{"name": "all", "hosts": ["shop.example"], "source": "file",
            "certificate": {"names": ["shop.example"], "not_after_unix": 4_000_000_000_u64}}]);
        for (warnings, local_only, said) in [
            (json!([NO_DNS]), false, NO_DNS),
            (json!([]), true, "this machine's own address only"),
        ] {
            let (mut a, _rx) = app();
            applied(&mut a, plan("https://shop.example/", warnings, local_only));
            fetched(&mut a, Screen::Certificates, there.clone());
            assert!(a.arriving.is_none());
            assert!(
                a.status
                    .contains("The gateway serves shop.example now, with a certificate.")
                    && a.status.contains(said),
                "{}",
                a.status
            );
            assert!(!a.status.contains("can be visited"), "{}", a.status);
        }
    }

    #[test]
    fn a_site_whose_change_was_not_sent_is_not_waited_for() {
        let (mut a, _rx) = app();
        a.done(site_plan(
            &json!({"url": "http://shop.example/", "names": ["shop.example"]}),
        ));
        // The panel has more to do than it can take.
        while a.send(Job::Me) {}
        a.key(key(KeyCode::Char('y')));
        assert_eq!(a.status, "busy; try again");
        a.done(Done::Changed(Ok(json!({"version": 2}))));
        assert_eq!(a.status, "applied; running version 2");
    }

    #[test]
    fn a_long_message_is_shown_whole_below_the_screen() {
        let (mut a, _rx) = routes_app();
        a.status = format!("the panel said: {}that-is-all", "because ".repeat(24));
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            let text = screen_text(&a, w, h);
            assert!(running(&text).contains(&a.status), "{w}x{h}: {text}");
        }
        // One longer than that leaves the screen its room, and a sign says
        // that more was cut.
        a.status = "because ".repeat(200);
        let text = screen_text(&a, 60, 20);
        assert!(text.trim_end().ends_with('…'), "{text}");
        assert!(text.matches("because").count() < 60, "{text}");
        // A dialog stays above it.
        a.status = format!("the panel said: {}that-is-all", "because ".repeat(24));
        a.help = true;
        let text = screen_text(&a, 80, 24);
        assert!(running(&text).contains(&a.status), "{text}");
        assert!(text.contains('╰') || text.contains('└'), "{text}");
    }

    #[test]
    fn a_long_message_stays_until_it_can_be_read() {
        let (mut a, _rx) = app();
        let start = Instant::now();
        a.status = "a word ".repeat(40);
        a.tick(start);
        a.tick(start + Duration::from_secs(20));
        assert!(!a.status.is_empty());
        a.tick(start + Duration::from_secs(40));
        assert!(a.status.is_empty());
    }

    #[test]
    fn a_new_site_says_when_it_can_be_visited() {
        let plan = |url: &str| {
            site_plan(
                &json!({"url": url, "names": ["shop.example", "www.shop.example"],
                              "warnings": [], "local_only": false}),
            )
        };
        let applied = |a: &mut App| a.done(Done::Changed(Ok(json!({"version": 2}))));
        let asks = |rx: &mpsc::Receiver<Job>| {
            let certs = |j| matches!(j, Job::Fetch(Screen::Certificates, _));
            rx.try_iter().any(certs)
        };
        let certificate = |state: Value, names: Value| {
            let mut c = json!({"name": "shop", "source": "acme", "acme_state": state,
                               "last_error": "NXDOMAIN", "certificate": null,
                               "hosts": ["shop.example", "www.shop.example"]});
            if names.is_array() {
                c["certificate"] = json!({"names": names, "not_after_unix": 4_000_000_000_u64});
            }
            json!([c])
        };

        let (mut a, rx) = app();
        a.done(plan("https://shop.example/"));
        a.tick(Instant::now());
        assert!(!asks(&rx), "nothing before it is applied");
        a.key(key(KeyCode::Char('y')));
        applied(&mut a);
        assert!(
            a.status
                .ends_with("https://shop.example/ waits for its certificate…")
        );
        a.tick(Instant::now());
        assert!(asks(&rx));
        // One name of two is not enough.
        fetched(
            &mut a,
            Screen::Certificates,
            certificate(json!("pending"), Value::Null),
        );
        let one = certificate(json!("valid"), json!(["shop.example"]));
        fetched(&mut a, Screen::Certificates, one);
        assert!(a.arriving.is_some());
        let both = certificate(json!("valid"), json!(["shop.example", "www.shop.example"]));
        fetched(&mut a, Screen::Certificates, both);
        assert_eq!(
            a.status,
            "shop.example and www.shop.example have a certificate and can be visited."
        );
        a.tick(Instant::now() + LOOK_FOR_IT_EVERY);
        assert!(!asks(&rx), "nothing to wait for any more");

        // Why there is none.
        let (mut a, _rx) = app();
        a.done(plan("https://shop.example/"));
        a.key(key(KeyCode::Char('y')));
        applied(&mut a);
        let refused = certificate(json!("failing"), Value::Null);
        fetched(&mut a, Screen::Certificates, refused);
        assert!(a.status.ends_with("NXDOMAIN"), "{}", a.status);

        // Not for ever.
        let (mut a, rx) = app();
        a.done(plan("https://shop.example/"));
        a.key(key(KeyCode::Char('y')));
        applied(&mut a);
        a.tick(Instant::now() + LOOK_FOR_IT_FOR);
        assert!(a.arriving.is_none() && !asks(&rx));

        // Without HTTPS at once; not at all when it was not applied.
        let (mut a, _rx) = app();
        a.done(plan("http://shop.example/"));
        a.key(key(KeyCode::Char('y')));
        applied(&mut a);
        // (Nobody looked whether visitors come here.)
        assert!(
            a.status
                .ends_with("The gateway serves shop.example and www.shop.example now.")
        );
        a.done(plan("https://shop.example/"));
        a.key(key(KeyCode::Char('n')));
        applied(&mut a);
        assert_eq!(a.status, "applied; running version 2");
        a.done(plan("https://shop.example/"));
        a.key(key(KeyCode::Char('y')));
        a.done(Done::Changed(Err("refused".into())));
        assert!(a.arriving.is_none() && a.status == "refused");
    }

    #[test]
    fn a_missing_agreement_leads_to_its_question() {
        let (mut a, _rx) = app();
        a.go(Screen::Routes);
        let doc = json!({"document": {"version": 1}, "version": 1});
        fetched(&mut a, Screen::Routes, doc);
        a.key(key(KeyCode::Char('a')));
        let f = a.form.as_mut().expect("the domain wizard");
        fill(f, df::DOMAIN, "shop.example");
        fill(f, df::TARGET, "3000");
        a.key(key(KeyCode::Enter));
        a.done(Done::Preview {
            title: "Add?".into(),
            pending: Pending::Apply {
                document: json!({}),
                note: String::new(),
            },
            base: Some(1),
            changes: Err("shop.example needs one: agree to Let's Encrypt's terms".into()),
            notes: Vec::new(),
        });
        let f = a.form.as_ref().expect("the form is back");
        assert_eq!(f.fields[f.at].0, ACME_FIELDS[0]);
    }

    #[test]
    fn typing_replaces_a_value_entered_from_the_keyboard() {
        let mut f = Form::new(
            "t".into(),
            vec![("A", "old".into()), ("B", "keep".into())],
            FormKind::Inspect,
            None,
            Value::Null,
        );
        f.choices = vec![Vec::new(), vec!["301".into(), "308".into()]];
        // Just opened: the value is selected and typing replaces it.
        assert!(f.all_selected());
        f.type_text("new");
        assert_eq!(f.fields[0].1, "new");
        assert!(!f.all_selected(), "the cursor is in the text now");
        f.type_text("er");
        assert_eq!(f.fields[0].1, "newer");
        // Entered again: Backspace removes the whole selection.
        f.focus(0);
        f.edit(input::Edit::Backspace);
        assert_eq!(f.fields[0].1, "");
        // ← or Home leave the value and put the cursor at its start.
        f.fields[0].1 = "abc".into();
        f.focus(0);
        f.edit(input::Edit::Home);
        f.type_text("x");
        assert_eq!(f.fields[0].1, "xabc");
        // → or End at its end.
        f.focus(0);
        f.edit(input::Edit::End);
        f.type_text("y");
        assert_eq!(f.fields[0].1, "xabcy");
        // A choice field: a cycled choice is selected too, so typing a
        // value of its own replaces it instead of appending to it.
        f.focus(1);
        f.cycle(1);
        assert_eq!(f.fields[1].1, "301");
        f.type_text("302");
        assert_eq!(f.fields[1].1, "302");
        // An empty field has nothing to select.
        f.fields[0].1.clear();
        f.focus(0);
        assert!(!f.all_selected());
    }

    #[test]
    fn typed_keys_and_a_paste_replace_the_selected_value_in_an_open_form() {
        let (mut a, _rx) = routes_app();
        a.key(key(KeyCode::Char('a')));
        type_text(&mut a, "first.test");
        a.key(key(KeyCode::Tab));
        a.key(key(KeyCode::BackTab));
        // Back on the domain: drawn selected, then replaced by a paste.
        let b = draw_at(&a, 120, 40);
        let (x, y) = find(&b, "first.test").expect("value drawn");
        assert!(
            b[(x, y)]
                .modifier
                .contains(Modifier::REVERSED | Modifier::UNDERLINED)
        );
        a.paste("second.test");
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "second.test");
        // A click puts the cursor where it lands: typing goes in there.
        let b = draw_at(&a, 120, 40);
        let (x, y) = find(&b, "second.test").expect("value drawn");
        click(&mut a, x + 6, y);
        type_text(&mut a, "x");
        assert_eq!(a.form.as_ref().unwrap().fields[0].1, "secondx.test");
    }

    #[test]
    fn the_help_scrolls_on_a_short_terminal_and_other_keys_close_it() {
        let (mut a, _rx) = routes_app();
        a.key(key(KeyCode::Char('?')));
        let top = screen_text(&a, 100, 16);
        assert!(top.contains("of") && top.contains("scroll"), "{top}");
        assert!(!top.contains("quit (q types"), "the last keys are below");
        a.key(key(KeyCode::End));
        let end = screen_text(&a, 100, 16);
        assert!(end.contains("Ctrl-O folder"), "{end}");
        assert!(a.help, "scroll keys keep it open");
        // Up from the end moves one line back, not from a value past it.
        let max = a.hits.borrow().help_max;
        assert!(max > 0);
        a.key(key(KeyCode::Up));
        assert_eq!(a.help_scroll, max - 1);
        a.key(key(KeyCode::PageUp));
        a.key(key(KeyCode::Home));
        assert_eq!(a.help_scroll, 0);
        // The wheel scrolls too.
        draw_at(&a, 100, 16);
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 50,
            row: 8,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(a.help_scroll, WHEEL.min(max));
        // Any other key closes it and does nothing else.
        assert!(!a.key(key(KeyCode::Char('q'))));
        assert!(!a.help);
        // Tall enough: nothing to scroll, the old title.
        a.key(key(KeyCode::Char('?')));
        assert_eq!(a.help_scroll, 0, "opens at the top");
        let tall = screen_text(&a, 120, 60);
        assert!(tall.contains("Esc or a click closes"), "{tall}");
        assert_eq!(a.hits.borrow().help_max, 0);
    }

    #[test]
    fn the_palette_marks_commands_the_credential_may_not_run() {
        let (mut a, rx) = routes_app();
        drain(&rx);
        // Before the panel answers, every command is offered.
        assert!(palette_matches("", None).iter().all(|e| e.2.is_none()));
        a.done(Done::Me(Ok(json!({"permissions": ["read"]}))));
        assert_eq!(a.perms.as_deref(), Some(&["read".to_owned()][..]));
        a.key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        type_text(&mut a, "dmn");
        let m = palette_matches("dmn", a.perms.as_deref());
        let add = m
            .iter()
            .find(|e| e.0 == "Add a domain (wizard)")
            .expect("listed");
        assert_eq!(add.2, Some("config_write"));
        // Allowed entries come first: the read-only ones rank above it.
        assert!(m.first().is_some_and(|e| e.2.is_none()) || m.iter().all(|e| e.2.is_some()));
        let text = screen_text(&a, 120, 40);
        assert!(text.contains("needs config_write"), "{text}");
        assert!(text.contains("not allowed for this credential"), "{text}");
        // Enter on a refused one says why and opens nothing.
        let at = m
            .iter()
            .position(|e| e.0 == "Add a domain (wizard)")
            .unwrap();
        a.palette.as_mut().unwrap().1 = at;
        a.key(key(KeyCode::Enter));
        assert!(a.form.is_none());
        assert!(a.palette.is_some(), "kept open to pick another");
        assert!(
            a.status.contains("lacks the config_write permission"),
            "{}",
            a.status
        );
        assert!(rx.try_recv().is_err(), "nothing asked of the API");
        // Reading commands still run.
        a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        type_text(&mut a, "go hist");
        a.key(key(KeyCode::Enter));
        assert_eq!(a.screen, Screen::History);
        // Two permissions: certificates alone is not enough to import.
        let p = vec!["read".to_owned(), "certificates".to_owned()];
        assert_eq!(
            lacking(&Command::ImportCertificate, Some(&p)),
            Some("config_write")
        );
        assert_eq!(lacking(&Command::RenewCertificate, Some(&p)), None);
        assert_eq!(lacking(&Command::Quit, Some(&[])), None);
        // An answer without permissions (an older panel) leaves all on.
        a.done(Done::Me(Ok(json!({}))));
        assert!(a.perms.is_none());
        a.done(Done::Me(Err("HTTP 404".into())));
        assert!(a.perms.is_none());
    }

    #[test]
    fn tab_moves_the_keys_to_the_sidebar_and_back() {
        let (mut a, _rx) = app();
        a.key(key(KeyCode::Tab));
        assert!(a.nav_focus);
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Down));
        assert_eq!(a.screen, Screen::Upstreams);
        a.key(key(KeyCode::Enter));
        assert!(!a.nav_focus);
        a.key(key(KeyCode::Down));
        assert_eq!(a.screen, Screen::Upstreams, "↓ now selects rows");
    }

    #[test]
    fn space_pauses_refreshes_and_the_menu_runs_a_screen_key() {
        let (mut a, rx) = routes_app();
        a.key(key(KeyCode::Char(' ')));
        assert!(a.paused);
        a.invalidate(Screen::Routes);
        a.tick(Instant::now());
        assert!(rx.try_recv().is_err(), "nothing fetched while paused");
        assert!(screen_text(&a, 120, 40).contains("PAUSED"));
        a.key(key(KeyCode::Char(' ')));
        a.tick(Instant::now());
        assert!(matches!(rx.try_recv(), Ok(Job::Fetch(Screen::Routes, _))));
        // A right click on a row selects it and opens the actions.
        let b = draw_at(&a, 120, 40);
        let (x, y) = find(&b, "old").expect("row");
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Right),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(a.selected, 1);
        assert!(a.menu.is_some());
        // Its keys run as on the screen.
        a.key(key(KeyCode::Char('e')));
        assert!(a.menu.is_none());
        assert!(a.form.as_ref().is_some_and(|f| f.title.contains("old")));
    }

    #[test]
    fn small_terminals_get_a_note_and_every_size_draws() {
        let (mut a, _rx) = routes_app();
        assert!(screen_text(&a, 30, 8).contains("Terminal too small"));
        a.key(key(KeyCode::Char('a')));
        for (w, h) in [
            (40, 10),
            (80, 24),
            (100, 30),
            (120, 40),
            (160, 50),
            (1, 1),
            (0, 0),
            (200, 60),
        ] {
            let _ = screen_text(&a, w, h);
        }
        a.key(key(KeyCode::Esc));
        a.key(key(KeyCode::Char('.')));
        assert!(a.menu.is_some());
        for (w, h) in [(40, 10), (80, 24), (200, 60)] {
            let _ = screen_text(&a, w, h);
        }
        // The header names the connection in words, not colour alone.
        let (mut a, _rx) = routes_app();
        assert!(screen_text(&a, 120, 40).contains("connected"));
        a.done(Done::Fetched(
            Screen::Routes,
            a.generation[idx(Screen::Routes)],
            Err("connection refused".into()),
        ));
        assert!(screen_text(&a, 120, 40).contains("stale"));
        // Wide terminals show the selected row's details.
        assert!(screen_text(&a, 170, 40).contains("Details"));
    }

    #[test]
    fn a_window_too_small_to_show_anything_takes_only_the_keys_that_quit() {
        for (w, h) in [(39, 12), (30, 14), (80, 9)] {
            // A preview is not applied, and not lost, unseen.
            let (mut a, rx) = app();
            drain(&rx);
            a.done(long_preview());
            assert!(screen_text(&a, w, h).contains("or q quits"), "{w}x{h}");
            for code in [
                KeyCode::Char('y'),
                KeyCode::Tab,
                KeyCode::Enter,
                KeyCode::Char('n'),
                KeyCode::Esc,
            ] {
                assert!(!a.key(key(code)), "{w}x{h}: {code:?}");
            }
            assert!(a.confirm.is_some(), "{w}x{h}: {}", a.status);
            assert!(rx.try_recv().is_err(), "{w}x{h}");
            assert!(a.key(key(KeyCode::Char('q'))), "{w}x{h}: q quits");
            assert!(a.key(ctrl('c')), "{w}x{h}: Ctrl-C quits");
            screen_text(&a, 80, 24);
            a.key(key(KeyCode::Char('y')));
            assert!(matches!(rx.try_recv(), Ok(Job::Apply { .. })), "{w}x{h}");
            // Nor does a form take what is typed, pasted or clicked.
            let (mut a, _rx) = routes_app();
            a.key(key(KeyCode::Char('a')));
            type_text(&mut a, "shop.example");
            screen_text(&a, w, h);
            type_text(&mut a, "xy");
            a.paste("more");
            click(&mut a, 2, 2);
            a.key(key(KeyCode::Esc));
            let f = a.form.as_ref().expect("the form");
            assert_eq!(f.fields[0].1, "shop.example", "{w}x{h}");
        }
    }

    // ---- text that is longer than its window ----

    /// A preview as a new domain without an address in DNS gives it.
    fn long_preview() -> Done {
        let note = |name: &str| {
            format!(
                "{name} has no address in DNS yet: add an A (or AAAA) record with this server's public address. Until then neither visitors nor the certificate's issuer find it"
            )
        };
        let changes = (0..6)
            .map(|i| Change {
                path: format!("/routes[id=r{i}]"),
                op: "added",
                old: None,
                new: None,
            })
            .collect();
        Done::Preview {
            title: "Add shop.example?".into(),
            pending: Pending::Apply {
                document: Value::Null,
                note: "n".into(),
            },
            base: Some(7),
            changes: Ok(changes),
            notes: vec![note("shop.example"), note("www.shop.example")],
        }
    }

    /// A panel that answers every request with what `answer` makes of its
    /// path and body.
    async fn panel(answer: fn(&str, &Value) -> Value) -> Client {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let mut got = Vec::new();
                let (path, body) = loop {
                    let mut chunk = [0; 4096];
                    let n = c.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "a whole request");
                    got.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&got);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    if let Ok(body) = serde_json::from_str::<Value>(body) {
                        let path = head.split(' ').nth(1).unwrap();
                        break (path.to_owned(), body);
                    }
                };
                let body = answer(&path, &body).to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                c.write_all((head + &body).as_bytes()).await.unwrap();
            }
        });
        Client::new(&Target {
            url,
            token: zeroize::Zeroizing::new("a-token-of-a-test".into()),
            ca_file: None,
        })
        .unwrap()
    }

    /// `/config/validate`, with the configuration's own warnings.
    fn validates(path: &str, document: &Value) -> Value {
        assert_eq!(path, "/api/v1/config/validate");
        let read = GatewayConfig::from_json(document.to_string().as_bytes());
        let warnings: Vec<Value> = read
            .expect("a valid document")
            .warnings()
            .iter()
            .map(|w| json!({"path": w.path, "message": w.message}))
            .collect();
        json!({"valid": true, "warnings": warnings})
    }

    /// Every row the window in front shows while `down` scrolls it from its
    /// first to its last, as running text.
    fn every_row(a: &mut App, w: u16, h: u16, down: KeyCode) -> String {
        let inside = |a: &App| {
            let inside = |row: &str| {
                let (_, rest) = row.split_once('│')?;
                Some(rest.rsplit_once('│')?.0.trim_end().to_owned())
            };
            let text = screen_text(a, w, h);
            let mut rows: Vec<String> = text.lines().filter_map(inside).collect();
            // (Below them are the keys and the buttons.)
            rows.truncate(rows.len() - 2);
            rows
        };
        let mut before = inside(a);
        let mut all = before.clone();
        loop {
            a.key(key(down));
            let now = inside(a);
            let same = |by: &usize| before[*by..] == now[..now.len() - by];
            let by = (0..now.len()).find(same).expect("no row is skipped");
            if by == 0 {
                return running(&all.join(" "));
            }
            all.extend_from_slice(&now[now.len() - by..]);
            before = now;
        }
    }

    #[tokio::test]
    async fn a_preview_says_what_the_panel_warns_of() {
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:80", "protocol": "http"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:81"}]}],
            "routes": [
                {"id": "older", "tenant": "t", "listeners": ["web"], "hosts": ["b.example"],
                 "middlewares": {"compress": true, "redirect": {"to": "https://c.example"}},
                 "action": {"type": "forward", "upstream": "app"}},
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.example"],
                 "middlewares": {"ip_allowlist": ["10.0.0.0/8"], "compress": true,
                                 "rate_limit": {"average": 5, "burst": 5, "period_seconds": 1}},
                 "action": {"type": "forward", "upstream": "app"}}]
        });
        let client = panel(validates).await;
        let never =
            "! route site: redirect answers every request, so compress never runs on this route";
        let (mut a, rx) = app();
        a.go(Screen::Routes);
        fetched(
            &mut a,
            Screen::Routes,
            json!({"version": 7, "document": doc}),
        );
        a.key(key(KeyCode::Down));
        a.key(key(KeyCode::Char('m')));
        set_field(&mut a, 0, "redirect");
        a.key(key(KeyCode::Enter));
        set_field(&mut a, 0, "https://b.example");
        drain(&rx);
        a.key(key(KeyCode::Enter));
        let job = rx.try_recv().expect("the preview");
        let Job::PreviewChange { new, .. } = &job else {
            panic!("{job:?}")
        };
        let new = new.clone();
        a.done(work(&client, job).await);
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            a.key(key(KeyCode::Home));
            let text = every_row(&mut a, w, h, KeyCode::Down);
            let (at, change) = (text.find(never), text.find("/middlewares/redirect"));
            assert!(at.is_some() && at < change, "{w}x{h}: {text}");
            // What was there before is no news: it comes last.
            let before = text.find("Warnings that were there before:");
            assert!(before.is_some() && change < before, "{w}x{h}: {text}");
            let older = "! route older: redirect answers every request";
            assert!(text.find(older) > before, "{w}x{h}: {text}");
        }
        // The redirect moved before the checks.
        a.key(key(KeyCode::Char('y')));
        let doc = json!({"version": 8, "document": new});
        fetched(&mut a, Screen::Routes, doc);
        a.key(key(KeyCode::Char('o')));
        for _ in 0..2 {
            a.key(key(KeyCode::Down));
        }
        for _ in 0..2 {
            a.key(key(KeyCode::Char('K')));
        }
        drain(&rx);
        a.key(key(KeyCode::Enter));
        a.asked.pop_front();
        a.done(work(&client, rx.try_recv().expect("the preview")).await);
        let text = every_row(&mut a, 80, 24, KeyCode::Down);
        let never_run = "! route site: redirect runs before ip_allowlist, rate_limit: every client gets the redirect, those checks never run here";
        let before = text.find("Warnings that were there before:");
        assert!(before.is_some(), "{text}");
        assert!(text.find(never_run) < before, "{text}");
        assert!(text.find(never) > before, "{text}");
    }

    fn change(path: &str, op: &'static str, old: Option<Value>, new: Option<Value>) -> Change {
        Change {
            path: path.into(),
            op,
            old,
            new,
        }
    }

    #[test]
    fn a_preview_shows_every_value_to_its_end() {
        let hosts: Vec<String> = (0..60).map(|i| format!("s{i}.shop.example")).collect();
        let route = json!({"action": {"type": "forward", "upstream": "app"}, "hosts": hosts,
                           "id": "new", "listeners": ["web", "secure"]});
        let policy: String = (0..40).map(|i| format!("https://p{i}.example ")).collect();
        let hidden = || Some(json!("(redacted)"));
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            let (mut a, _rx) = app();
            a.done(preview_of(
                "t",
                Ok(vec![
                    change("/routes[id=new]", "added", None, Some(route.clone())),
                    change(
                        "/policy",
                        "changed",
                        Some(json!(format!("{policy}'self'"))),
                        Some(json!(format!("{policy}'none'"))),
                    ),
                    change("/hash", "changed", hidden(), hidden()),
                ]),
            ));
            let text = every_row(&mut a, w, h, KeyCode::Down);
            // (No name is broken in two.)
            for name in hosts.iter().map(String::as_str).chain([
                "\"upstream\": \"app\"",
                "[\"web\", \"secure\"]",
                "'self' → ",
                "'none'",
                "/hash another value (not shown)",
            ]) {
                assert!(text.contains(name), "{w}x{h}: {name}: {text}");
            }
            assert_eq!(text.matches("another value").count(), 1, "{w}x{h}: {text}");
        }
    }

    #[test]
    fn a_value_with_room_between_its_parts_is_the_same_value() {
        let v = json!({"a": [1, null, {"b,c: d": "x, y: \"z\""}], "e": {}, "f": [], "g": true});
        let text = spaced(&v);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), v);
        assert!(text.starts_with("{\"a\": [1, null, {"), "{text}");
    }

    #[test]
    fn a_preview_leaves_no_change_out_without_a_word() {
        let many = |n: usize, value: &str| {
            let of = |i| {
                change(
                    &format!("/routes[id=r{i}]"),
                    "added",
                    None,
                    Some(json!(value)),
                )
            };
            preview_of("Import?", Ok((0..n).map(of).collect()))
        };
        let at_the_end = |d: Done| {
            let (mut a, _rx) = app();
            a.done(d);
            screen_text(&a, 80, 24);
            a.key(key(KeyCode::End));
            in_the_window(&a, 80, 24)
        };
        let text = at_the_end(many(620, "x"));
        assert!(text.contains("+ /routes[id=r619] x"), "{text}");
        assert!(text.contains("of 620,"), "{text}");
        // More than anybody reads: it says how many are missing.
        let text = at_the_end(many(5000, &"x".repeat(100)));
        let (shown, _) = text
            .rsplit_once(" more changes are not shown")
            .expect(&text);
        let (before, missing) = shown.rsplit_once(' ').expect(&text);
        let missing: usize = missing.parse().expect(&text);
        assert!((1..5000).contains(&missing), "{text}");
        let last = format!("/routes[id=r{}]", 4999 - missing);
        assert!(before.contains(&last), "{last}: {text}");
        // The same for one value.
        let text = at_the_end(many(1, &"x".repeat(50_000)));
        assert!(text.contains(" more characters are not shown)"), "{text}");
    }

    #[tokio::test]
    async fn a_plan_shows_the_values_it_changes() {
        let client = panel(|_, _| {
            json!({"version": 7, "valid": true, "document": {}, "notes": [], "changes": [
                {"path": "/routes[id=shop]", "op": "added", "new": {"hosts": ["shop.example"]}},
                {"path": "/routes[id=old]", "op": "removed", "old": {"hosts": ["old.example"]}},
                {"path": "/upstreams[id=a]/weight", "op": "changed", "old": 1, "new": 25}]})
        })
        .await;
        let (mut a, _rx) = app();
        a.send(Job::Me);
        let plan = Job::Plan {
            path: "/api/v1/rollouts/plan".into(),
            body: json!({}),
            title: "Canary?".into(),
            note: "n".into(),
        };
        a.done(work(&client, plan).await);
        let text = in_the_window(&a, 80, 24);
        assert!(
            text.contains("+ /routes[id=shop] {\"hosts\": [\"shop.example\"]}"),
            "{text}"
        );
        assert!(
            text.contains("- /routes[id=old] {\"hosts\": [\"old.example\"]}"),
            "{text}"
        );
        assert!(text.contains("~ /upstreams[id=a]/weight 1 → 25"), "{text}");
    }

    #[test]
    fn a_preview_with_long_notes_shows_its_last_change_too() {
        let (mut a, _rx) = app();
        a.done(long_preview());
        a.key(key(KeyCode::End));
        let text = screen_text(&a, 80, 24);
        assert!(text.contains("/routes[id=r5]"), "{text}");
    }

    #[test]
    fn a_preview_is_as_tall_as_its_rows_and_scrolls_to_the_last() {
        // Where the window has room, all of it is there at once.
        let (mut a, _rx) = app();
        a.done(long_preview());
        let text = screen_text(&a, 120, 40);
        assert!(text.contains("/routes[id=r5]"), "{text}");
        assert!(!text.contains("scroll"), "{text}");
        // Where it has not, the last row says so and the arrows get there.
        for (w, h) in [(80, 14), (60, 20), (60, 14)] {
            let (mut a, _rx) = app();
            a.done(long_preview());
            let text = screen_text(&a, w, h);
            assert!(!text.contains("/routes[id=r5]"), "{w}x{h}:\n{text}");
            assert!(text.contains("PgDn scroll"), "{w}x{h}:\n{text}");
            for _ in 0..40 {
                a.key(key(KeyCode::Down));
                screen_text(&a, w, h);
            }
            let text = screen_text(&a, w, h);
            assert!(text.contains("/routes[id=r5]"), "{w}x{h}:\n{text}");
            // From the end one key goes one row back.
            let end = a.confirm.as_ref().expect("open").scroll;
            a.key(key(KeyCode::Up));
            assert_eq!(a.confirm.as_ref().expect("open").scroll, end - 1);
        }
    }

    #[test]
    fn enter_shows_the_whole_row_on_a_small_terminal() {
        let why = "authorization for shop.example failed: 403 urn:ietf:params:acme:error:unauthorized: 203.0.113.7: Invalid response from http://shop.example/.well-known/acme-challenge/abc: 404";
        for (w, h) in [(80, 24), (60, 20)] {
            let (mut a, _rx) = app();
            a.go(Screen::Certificates);
            fetched(
                &mut a,
                Screen::Certificates,
                json!([{"name": "domain-shop-example", "source": "acme", "acme_state": "failing",
                        "hosts": ["shop.example"], "last_error": why}]),
            );
            a.key(key(KeyCode::Enter));
            let text: String = screen_text(&a, w, h).split_whitespace().collect();
            assert!(text.contains("acme-challenge/abc:404"), "{w}x{h}: {text}");
        }
    }

    #[test]
    fn a_text_of_any_length_is_cleaned_and_stays_whole() {
        for n in [0, 1, 999, 1000, 1001, 4500] {
            let text = "a\u{1b}é\u{202e}".repeat(n);
            assert_eq!(sanitize_all(&text), "a é ".repeat(n), "{n}");
        }
    }

    #[test]
    fn enter_shows_a_row_with_hundreds_of_names_to_its_end() {
        let hosts: Vec<String> = (0..300).map(|i| format!("s{i}.shop.example")).collect();
        let (mut a, _rx) = app();
        a.go(Screen::Certificates);
        fetched(
            &mut a,
            Screen::Certificates,
            json!([{"name": "many", "source": "files", "hosts": hosts}]),
        );
        a.key(key(KeyCode::Enter));
        a.key(key(KeyCode::End));
        let text = screen_text(&a, 80, 24);
        assert!(text.contains("s299.shop.example"), "{text}");
    }

    #[test]
    fn the_viewer_scrolls_by_rows_and_says_that_there_is_more() {
        let (mut a, _rx) = app();
        a.done(Done::Show(Ok(Viewer {
            title: "Labels".into(),
            lines: vec!["word ".repeat(400) + "last"],
            scroll: 0,
        })));
        let text = screen_text(&a, 80, 24);
        assert!(!text.contains("last"), "{text}");
        assert!(text.contains("1-22 of 26"), "{text}");
        a.key(key(KeyCode::End));
        let text = screen_text(&a, 80, 24);
        assert!(text.contains("last"), "{text}");
        assert!(text.contains("5-26 of 26"), "{text}");
        a.key(key(KeyCode::Up));
        assert!(screen_text(&a, 80, 24).contains("4-25 of 26"));
        // Everything fits: nothing to scroll.
        let text = screen_text(&a, 120, 40);
        assert!(text.contains("last") && !text.contains(" of "), "{text}");
    }

    #[test]
    fn a_window_names_a_key_that_closes_it() {
        use KeyCode::{Char, Down, End, Esc, Home, PageDown, PageUp, Up};
        // The keys that scroll do nothing where all of it is in view, so
        // not every key closes it.
        let scroll = [Up, Down, PageUp, PageDown, Home, End, Char('j'), Char('k')];
        let (mut a, _rx) = app();
        a.done(Done::Show(Ok(Viewer {
            title: "Labels".into(),
            lines: vec!["one".into()],
            scroll: 0,
        })));
        for code in scroll {
            let text = screen_text(&a, 80, 24);
            assert!(text.contains("Esc closes"), "{text}");
            assert!(!text.contains("any key"), "{text}");
            a.key(key(code));
            assert!(a.viewer.is_some(), "{code:?}");
        }
        a.key(key(Esc));
        assert!(a.viewer.is_none());
        a.key(key(Char('?')));
        for code in scroll {
            let text = screen_text(&a, 120, 60);
            assert!(text.contains("Esc or a click closes"), "{text}");
            assert!(!text.contains("any key"), "{text}");
            a.key(key(code));
            assert!(a.help, "{code:?}");
        }
        a.key(key(Esc));
        assert!(!a.help);
    }

    #[test]
    fn a_question_about_a_text_says_what_n_does_to_it() {
        for (why, more) in [("not JSON", 0), ("a reason with many lines", 60)] {
            for (w, h) in [(120, 40), (80, 24), (60, 20)] {
                let (mut a, _rx, edit) = in_the_editor();
                a.edit_again(edit, why);
                let asked = a.confirm.as_mut().expect("the question");
                asked.lines.extend(vec!["a line".to_owned(); more]);
                let text = in_the_window(&a, w, h);
                assert!(
                    text.contains("y edits · Esc or n drops it"),
                    "{w}x{h}: {text}"
                );
                assert_eq!(text.contains("scroll"), more > 0, "{w}x{h}: {text}");
            }
        }
    }

    #[test]
    fn the_order_editor_shows_its_warnings_and_every_step() {
        let mut document = order_document();
        let hash = format!("$2y$05${}", "a".repeat(53));
        let more = json!({"basic_auth": [{"username": "ops", "hash": hash}],
                          "request_headers": {"X-A": "a"}, "response_headers": {"X-B": "b"}});
        let route = document["routes"][0]["middlewares"].as_object_mut();
        route.unwrap().extend(more.as_object().unwrap().clone());
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            let (mut a, _rx) = app();
            a.go(Screen::Routes);
            fetched(
                &mut a,
                Screen::Routes,
                json!({"version": 7, "document": document}),
            );
            a.key(key(KeyCode::Char('o')));
            // The redirect moves to the top.
            let o = a.order.as_ref().expect("open");
            let redirect = |r: &OrderRow| r.kind.name() == "redirect";
            for _ in 0..o.rows.iter().position(redirect).unwrap() {
                a.key(key(KeyCode::Down));
            }
            for _ in 0..7 {
                a.key(key(KeyCode::Char('K')));
            }
            let o = a.order.as_ref().expect("open").clone();
            assert!(redirect(&o.rows[0]) && o.rows.len() == 7, "{:?}", o.rows);
            let lines = order_preview(&document, "site", &o.rows);
            let warnings = || lines.iter().filter(|l| l.starts_with('!'));
            assert_eq!(warnings().count(), 2, "{lines:?}");
            // Whichever row is selected, the warnings are in view with it.
            let drawn = |r: &OrderRow| {
                let kind = if r.access { "access" } else { "fixed" };
                format!("[x] {kind} {}", r.kind.name())
            };
            for row in &o.rows {
                let text = in_the_window(&a, w, h);
                assert!(text.contains(&drawn(row)), "{w}x{h}: {text}");
                for l in warnings() {
                    assert!(text.contains(l), "{w}x{h}: {l}: {text}");
                }
                a.key(key(KeyCode::Down));
            }
            // The rest is a key away, and the window says that it is there.
            let text = in_the_window(&a, w, h);
            assert_eq!(text.contains("PgDn scroll"), h < 40, "{w}x{h}: {text}");
            a.key(key(KeyCode::PageUp));
            let text = every_row(&mut a, w, h, KeyCode::PageDown);
            for l in &lines {
                assert!(text.contains(&running(l)), "{w}x{h}: {l}: {text}");
            }
            // An arrow goes back to the rows.
            a.key(key(KeyCode::Up));
            assert_eq!(a.order.as_ref().expect("open").at, 5);
            let text = in_the_window(&a, w, h);
            assert!(text.contains(&drawn(&o.rows[5])), "{w}x{h}: {text}");
        }
    }

    #[test]
    fn the_wheel_scrolls_the_order_editor_and_selects_nothing() {
        let (mut a, _rx) = app();
        let document = order_document();
        a.order = Some(OrderEditor {
            route: "site".into(),
            rows: order_rows(&document, "site").unwrap(),
            at: 0,
            scroll: None,
            base: Some(3),
            document,
        });
        let before = in_the_window(&a, 60, 14);
        a.mouse_event(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 30,
            row: 7,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(a.order.as_ref().expect("open").at, 0);
        assert_ne!(in_the_window(&a, 60, 14), before);
    }

    #[test]
    fn a_click_in_the_order_editor_takes_the_row_under_the_pointer() {
        for (w, h) in [(120, 40), (80, 24), (60, 24)] {
            let (mut a, _rx) = app();
            let document = order_document();
            a.order = Some(OrderEditor {
                route: "site".into(),
                rows: order_rows(&document, "site").unwrap(),
                at: 0,
                scroll: None,
                base: Some(3),
                document,
            });
            let shown = [
                "] access  ip_allowlist",
                "] access  rate_limit",
                "] access  redirect",
                "] fixed   compress",
            ];
            for (k, row) in shown.into_iter().enumerate() {
                let (x, y) = find(&draw_at(&a, w, h), row).expect(row);
                click(&mut a, x, y);
                assert_eq!(a.order.as_ref().expect("open").at, k, "{w}x{h} {row}");
            }
            let (x, y) = find(&draw_at(&a, w, h), "Cancel  Esc").expect("the button");
            click(&mut a, x + 1, y);
            assert!(a.order.is_none(), "{w}x{h}: Cancel closes");
        }
    }

    #[test]
    fn the_command_that_turns_static_sites_on_is_shown_whole() {
        let (mut a, _rx) = app();
        a.go(Screen::Sites);
        fetched(
            &mut a,
            Screen::Sites,
            json!({"sites": {"enabled": false}, "config": {"version": 1, "document": {}}}),
        );
        for (w, h) in [(80, 24), (60, 20)] {
            let text = screen_text(&a, w, h);
            // (Without the sidebar, which stands beside each row.)
            let joined: String = text.split_whitespace().collect();
            assert!(joined.contains("site-uploads"), "{text}");
            assert!(joined.contains("--on"), "{text}");
        }
    }

    #[test]
    fn long_notes_leave_the_table_its_room() {
        let (mut a, _rx) = app();
        a.go(Screen::Security);
        let check = |i: usize| {
            json!({"level": "warning", "id": format!("check-{i}"), "title": "Something to look at",
                   "detail": "a sentence that says what is wrong and what to do about it. ".repeat(4)})
        };
        let checks: Vec<Value> = (0..5).map(check).collect();
        fetched(
            &mut a,
            Screen::Security,
            json!({"posture": {"checks": checks}, "waf": null,
                   "audit": [{"id": 1, "actor": "owner@example.com", "action": "auth.login",
                              "target": "", "detail": {}, "ip": "", "at": 1}]}),
        );
        for (w, h) in [(80, 24), (60, 20)] {
            let text = screen_text(&a, w, h);
            for i in 0..5 {
                assert!(text.contains(&format!("check-{i}")), "{w}x{h}:\n{text}");
            }
            assert!(text.contains("auth.login"), "{w}x{h}:\n{text}");
            assert!(text.contains('…'), "cut, and it says so {w}x{h}:\n{text}");
        }
    }

    #[test]
    fn a_long_refusal_is_shown_whole_in_the_form() {
        let (mut a, _rx) = routes_app();
        a.key(key(KeyCode::Char('a')));
        let why = format!("the plan was refused: {}that-is-all", "because ".repeat(50));
        a.form.as_mut().expect("the wizard").error = Some(why);
        let text = screen_text(&a, 80, 30);
        assert!(text.contains("that-is-all"), "{text}");
        // Less room: the field in front stays, and a sign says that more was
        // cut.
        let text = screen_text(&a, 60, 14);
        assert!(text.contains(df::DOMAIN), "{text}");
        assert!(text.contains('…') && text.contains("Cancel"), "{text}");
    }

    /// What stands inside the window in front, as running text.
    fn in_the_window(a: &App, w: u16, h: u16) -> String {
        let text = screen_text(a, w, h);
        let inside = |row: &str| {
            let (_, rest) = row.split_once('│')?;
            Some(rest.rsplit_once('│')?.0.to_owned())
        };
        running(
            &text
                .lines()
                .filter_map(inside)
                .collect::<Vec<_>>()
                .join(" "),
        )
    }

    #[test]
    fn the_help_shows_every_key_whole() {
        for (w, h) in [(80, 60), (60, 60), (44, 60)] {
            let (mut a, _rx) = routes_app();
            a.key(key(KeyCode::Char('?')));
            let text = in_the_window(&a, w, h);
            let all = keys::on(Screen::Routes).iter();
            for (k, _, what) in all.chain(&keys::EVERYWHERE) {
                assert!(text.contains(&format!("{k} {what}")), "{w}: {k}: {text}");
            }
            assert!(text.contains("typing replaces a selected value"), "{text}");
            assert!(text.contains("Esc cancel"), "{w}: {text}");
        }
    }

    #[test]
    fn a_long_question_is_shown_whole() {
        let asked = "Purge https://a-long-name-of-a-shop.example.com/pictures and everything that is stored below it from the cache?";
        for (w, h) in [(120, 40), (80, 24), (60, 20)] {
            let (mut a, _rx) = routes_app();
            a.done(preview_of(asked, Ok(Vec::new())));
            let text = in_the_window(&a, w, h);
            assert!(text.contains(asked), "{w}: {text}");
            assert!(text.contains("Tab and Enter choose"), "{w}: {text}");
            // With more than fits, the keys are still all there.
            a.confirm.as_mut().expect("the question").lines = vec!["a line".into(); 60];
            let text = in_the_window(&a, w, h);
            assert!(
                text.contains("scroll · y applies · Esc cancels"),
                "{w}: {text}"
            );
        }
    }

    #[test]
    fn the_folder_picker_says_everything_at_every_width() {
        let why = "no folder of the server is open to the panel: name them with --browse-root when it starts, one for each folder, and-that-is-all";
        let deep = "/srv/customers/example.com/releases/2026-12-01/packages/web/public";
        let listing = json!({"root": 0, "path": "a", "absolute": deep, "entries": [
            {"name": "assets", "kind": "dir"},
            {"name": "a-very-long-name-".repeat(6), "kind": "file", "size": 1}]});
        for (w, h) in [(80, 24), (60, 20)] {
            let (mut a, _rx) = routes_app();
            a.key(key(KeyCode::Char('a')));
            a.key(key(KeyCode::Tab));
            a.key(ctrl('o'));
            let mut answer = |roots: bool, answer: Result<Value, String>| {
                a.done(Done::Browse {
                    generation: a.picker_generation,
                    roots,
                    answer,
                });
                screen_text(&a, w, h)
            };
            let text = answer(false, Ok(listing.clone()));
            assert!(text.contains("packages/web/public "), "{w}: {text}");
            let name = text.lines().find(|l| l.contains("a-very-long-name-"));
            assert!(name.is_some_and(|l| l.contains('…')), "{w}: {text}");
            assert!(text.contains("opens it"), "{w}: {text}");
            let text = answer(true, Err(why.into()));
            assert!(text.contains("and-that-is-all"), "{w}: {text}");
            assert!(text.contains("Close"), "{w}: {text}");
        }
    }

    #[test]
    fn the_signs_of_a_choice_are_visible_at_every_width() {
        for (w, h) in [(120, 40), (80, 30), (60, 30)] {
            let (mut a, _rx) = routes_app();
            a.key(key(KeyCode::Char('a')));
            let choices = a.form.as_ref().expect("the wizard").choices.clone();
            let fields = choices.len();
            for k in (0..fields).filter(|k| !choices[*k].is_empty()) {
                a.form.as_mut().expect("the wizard").focus(k);
                let b = draw_at(&a, w, h);
                let before = a.form.as_ref().expect("the wizard").fields[k].1.clone();
                // The row of the field in front is the one with the mark.
                let (x, y) = find(&b, "›").expect("the mark");
                let label: String = (x..b.area.width)
                    .map(|x| b[(x, y)].symbol().to_owned())
                    .collect();
                let at = label.chars().position(|c| c == '▸');
                let at = at.unwrap_or_else(|| panic!("{w}: no sign beside {label}"));
                click(&mut a, x + u16::try_from(at).unwrap(), y);
                let after = &a.form.as_ref().expect("the wizard").fields[k].1;
                assert_ne!(*after, before, "{w}: a click on the sign of {label}");
            }
        }
    }
}
