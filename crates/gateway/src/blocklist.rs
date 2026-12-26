//! The document's `blocklist`: clients no route answers (ADR G0021).
//!
//! Every list is kept as sorted, merged ranges, so a request costs a
//! binary search per list. Lists are read and fetched by tasks of their
//! own, never by a request, and an apply does not wait for a download. A
//! list that cannot be read or fetched keeps what it held before.

use crate::cert_watch::FileStamp;
use crate::geoip::AsnDb;
use crate::metrics::Metrics;
use crate::net::Networks;
use arc_swap::ArcSwap;
use ployrix_gateway_config::blocklist::{Blocklist as Settings, Source, shown};
use ployrix_gateway_config::parse_cidr;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

/// Longest list read, from a file or a server.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 500_000;
/// The widest networks taken from somebody else's list: an entry above
/// these is a mistake that would shut out a good part of the internet.
const WIDEST: (u8, u8) = (8, 16);
/// The addresses clients of the internet have: IPv4 without 0/8, 10/8,
/// 127/8 and what is above 223/8, and 2000::/3.
const PUBLIC_V4: [(u32, u32); 3] = [
    (0x0100_0000, 0x09ff_ffff),
    (0x0b00_0000, 0x7eff_ffff),
    (0x8000_0000, 0xdfff_ffff),
];
const PUBLIC_V6: (u128, u128) = (0x2 << 124, (0x4 << 124) - 1);
/// How many of them somebody else's list may hold: a sixteenth of IPv4,
/// and of IPv6 half of what a whole continent's registry hands out. Known
/// lists of bad addresses stay far below.
const MOST_V4: u64 = (221 << 24) / 16;
const MOST_V6: u128 = 1 << 115;
/// How often a file is looked at.
const FILE_INTERVAL: Duration = Duration::from_secs(5);
/// How old a fetched list gets.
#[cfg(feature = "api-gateway")]
const FETCH_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// Waits after failed fetches in a row; the last one repeats.
#[cfg(feature = "api-gateway")]
const RETRY: [u64; 4] = [60, 300, 900, 3_600];
#[cfg(feature = "api-gateway")]
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Where fetched lists are kept, in the state directory.
const DIR: &str = "blocklists";

/// A number of addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Width {
    v4: u64,
    v6: u128,
}

impl Width {
    /// More of the internet than a list of bad addresses can hold.
    fn too_much(self) -> bool {
        self.v4 > MOST_V4 || self.v6 > MOST_V6
    }

    /// The part of what lists may hold.
    #[allow(clippy::cast_precision_loss)] // To compare them only.
    fn share(self) -> f64 {
        (self.v4 as f64 / MOST_V4 as f64).max(self.v6 as f64 / MOST_V6 as f64)
    }

    fn plus(self, other: Self) -> Self {
        Self {
            v4: self.v4.saturating_add(other.v4),
            v6: self.v6.saturating_add(other.v6),
        }
    }
}

const TOO_MUCH: &str =
    "holds, together with the narrower fetched lists, too much of the internet for bad addresses";

/// How much each fetched list holds: many that are each just small enough
/// must not shut out the internet together. When they would, the widest are
/// left out, so none can push the others aside by growing.
#[derive(Debug, Default)]
struct Widths(Mutex<Vec<Held>>);

#[derive(Debug, Clone)]
struct Held {
    list: Box<str>,
    width: Width,
    left_out: Arc<AtomicBool>,
}

impl Widths {
    /// Counts `list` with `width` from now on, unless it is one of those
    /// that are too much. `left_out` says so later on.
    fn take(&self, list: &str, width: Width, left_out: &Arc<AtomicBool>) -> Result<(), String> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut new: Vec<Held> = all.iter().filter(|h| *h.list != *list).cloned().collect();
        new.push(Held {
            list: list.into(),
            width,
            left_out: left_out.clone(),
        });
        let fit = fitting(&new);
        if fit.last() != Some(&true) {
            return Err(TOO_MUCH.into());
        }
        *all = new;
        settle(&all, &fit);
        Ok(())
    }

    fn forget(&self, list: &str) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|h| *h.list != *list);
        settle(&all, &fitting(&all));
    }
}

/// Which of the lists are within the bound together, from the narrowest on.
fn fitting(all: &[Held]) -> Vec<bool> {
    let mut order: Vec<usize> = (0..all.len()).collect();
    order.sort_by(|a, b| all[*a].width.share().total_cmp(&all[*b].width.share()));
    let mut fit = vec![false; all.len()];
    let mut sum = Width::default();
    for i in order {
        let with = sum.plus(all[i].width);
        if !with.too_much() {
            fit[i] = true;
            sum = with;
        }
    }
    fit
}

fn settle(all: &[Held], fit: &[bool]) {
    for (h, fits) in all.iter().zip(fit) {
        if h.left_out.swap(!fits, Relaxed) == *fits {
            if *fits {
                tracing::info!(list = %shown(&h.list), "blocklist in use again");
            } else {
                tracing::warn!(list = %shown(&h.list), error = TOO_MUCH, "blocklist left out");
            }
        }
    }
}

/// Address ranges, sorted and without overlaps.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ranges {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl Ranges {
    /// How many of the internet's addresses it holds.
    fn width(&self) -> Width {
        let v4: u64 = PUBLIC_V4
            .iter()
            .flat_map(|(from, to)| {
                self.v4
                    .iter()
                    .filter(move |(a, b)| a <= to && b >= from)
                    .map(move |(a, b)| u64::from(b.min(to) - a.max(from)) + 1)
            })
            .sum();
        let (from, to) = PUBLIC_V6;
        let v6: u128 = self
            .v6
            .iter()
            .filter(|(a, b)| *a <= to && *b >= from)
            .map(|(a, b)| b.min(&to) - a.max(&from) + 1)
            .sum();
        Width { v4, v6 }
    }

    pub fn new(entries: &[(IpAddr, u8)]) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (ip, bits) in entries {
            match ip {
                IpAddr::V4(a) => {
                    let host = u32::MAX.checked_shr(u32::from(*bits)).unwrap_or(0);
                    v4.push((u32::from(*a) & !host, u32::from(*a) | host));
                }
                IpAddr::V6(a) => {
                    let host = u128::MAX.checked_shr(u32::from(*bits)).unwrap_or(0);
                    v6.push((u128::from(*a) & !host, u128::from(*a) | host));
                }
            }
        }
        Self {
            v4: merged(v4),
            v6: merged(v6),
        }
    }

    /// `ip` in canonical form.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => within(&self.v4, u32::from(a)),
            IpAddr::V6(a) => within(&self.v6, u128::from(a)),
        }
    }
}

fn merged<T: Ord + Copy>(mut v: Vec<(T, T)>) -> Box<[(T, T)]> {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for (from, to) in v {
        match out.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => out.push((from, to)),
        }
    }
    out.into_boxed_slice()
}

fn within<T: Ord + Copy>(v: &[(T, T)], x: T) -> bool {
    let after = v.partition_point(|(from, _)| *from <= x);
    after > 0 && x <= v[after - 1].1
}

/// A list, read.
#[derive(Debug, Default)]
pub struct Parsed {
    pub ranges: Ranges,
    pub entries: usize,
    /// Lines that are neither an address nor a remark, and networks too
    /// wide to be meant.
    pub skipped: usize,
}

/// A line of a list in JSON Lines (Spamhaus DROP); the last one describes
/// the list.
#[derive(serde::Deserialize)]
struct Row<'a> {
    #[serde(borrow)]
    cidr: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, rename = "type")]
    kind: Option<std::borrow::Cow<'a, str>>,
}

/// Reads a list: an address or network a line, first on it, or one JSON
/// object a line with a `cidr`. `#`, `;` and `//` start remarks. `ours`: a
/// file of the operator, who may block any network and none.
pub fn parse(text: &str, ours: bool) -> Result<Parsed, String> {
    let mut entries = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        let found = if line.starts_with('{') {
            match serde_json::from_str::<Row<'_>>(line) {
                Ok(r) if r.cidr.is_none() && r.kind.as_deref() == Some("metadata") => continue,
                Ok(r) => r.cidr.and_then(|c| parse_cidr(&c).ok()),
                Err(_) => None,
            }
        } else {
            line.split([' ', '\t', ';', '#', ','])
                .next()
                .and_then(|e| parse_cidr(e).ok())
        };
        match found {
            Some((ip, bits)) if ours || bits >= if ip.is_ipv4() { WIDEST.0 } else { WIDEST.1 } => {
                entries.push((ip, bits));
            }
            _ => skipped += 1,
        }
        if entries.len() > MAX_ENTRIES {
            return Err(format!("more than {MAX_ENTRIES} entries"));
        }
    }
    if skipped > entries.len() || (entries.is_empty() && !ours) {
        return Err(format!(
            "not a list of addresses ({} found, {skipped} lines not understood)",
            entries.len()
        ));
    }
    let ranges = Ranges::new(&entries);
    if !ours && ranges.width().too_much() {
        return Err(
            "holds too much of the internet for a list of bad addresses; to block that much, keep it in a file of your own or use the routes' countries"
                .into(),
        );
    }
    Ok(Parsed {
        entries: entries.len(),
        ranges,
        skipped,
    })
}

/// How a source is doing (`GET /blocklist`).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Status {
    pub source: String,
    pub entries: usize,
    pub skipped: usize,
    /// When the list in use was read or fetched (Unix time).
    pub updated_at: Option<u64>,
    /// Why the last try failed; the list before it stays in use.
    pub error: Option<String>,
}

/// One source, kept across configuration changes.
struct List {
    name: Box<str>,
    /// The name without a key in it.
    shown: Box<str>,
    source: Source,
    ranges: ArcSwap<Ranges>,
    status: Mutex<Status>,
    stamp: Mutex<Option<FileStamp>>,
    /// Where a fetched list is kept.
    #[cfg_attr(not(feature = "api-gateway"), allow(dead_code))]
    copy: Option<PathBuf>,
    widths: Arc<Widths>,
    /// All lists together are too much, and this is one of the widest.
    left_out: Arc<AtomicBool>,
    task: OnceLock<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for List {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("List")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Drop for List {
    fn drop(&mut self) {
        if let Some(t) = self.task.get() {
            t.abort();
        }
        self.widths.forget(&self.name);
    }
}

impl List {
    /// Reads what is there already: the file, or the copy of an earlier
    /// fetch. Blocking.
    fn open(name: &str, state_dir: Option<&Path>, widths: &Arc<Widths>) -> Result<Self, String> {
        let source = Source::parse(name)?;
        #[cfg(not(feature = "api-gateway"))]
        if matches!(source, Source::Urls(_)) {
            return Err(
                "this gateway was built without the API Gateway, which fetches lists; name a file"
                    .into(),
            );
        }
        let copy = state_dir.map(|d| {
            let id = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
            let id: String = id.as_ref()[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            d.join(DIR).join(format!("{id}.txt"))
        });
        let list = Self {
            name: name.into(),
            shown: shown(name).into(),
            source,
            ranges: ArcSwap::default(),
            status: Mutex::new(Status {
                source: shown(name).into_owned(),
                ..Status::default()
            }),
            stamp: Mutex::new(None),
            copy,
            widths: widths.clone(),
            left_out: Arc::default(),
            task: OnceLock::new(),
        };
        match &list.source {
            Source::File(p) => list.read_file(p)?,
            Source::Urls(_) => {
                #[cfg(feature = "api-gateway")]
                list.read_copy();
            }
        }
        Ok(list)
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, parsed: Parsed, at: u64) -> Result<(), String> {
        // The operator's own files hold what they are meant to.
        if matches!(self.source, Source::Urls(_)) {
            self.widths
                .take(&self.name, parsed.ranges.width(), &self.left_out)?;
        }
        let mut st = self.status();
        st.entries = parsed.entries;
        st.skipped = parsed.skipped;
        st.updated_at = Some(at);
        st.error = None;
        self.ranges.store(Arc::new(parsed.ranges));
        Ok(())
    }

    /// Reads the file when it is not the one read last.
    fn read_file(&self, path: &Path) -> Result<(), String> {
        let now = FileStamp::of(path);
        {
            let mut last = self.stamp.lock().unwrap_or_else(PoisonError::into_inner);
            if now.is_some() && *last == now {
                return Ok(());
            }
            *last = now;
        }
        let shown = path.display();
        let read = read_bounded(path)
            .and_then(|(text, _)| parse(&text, true))
            .and_then(|p| self.take(p, now_unix()))
            .map_err(|e| format!("{shown}: {e}"));
        match read {
            Ok(()) => Ok(()),
            Err(e) => {
                self.failed(&e);
                Err(e)
            }
        }
    }

    fn failed(&self, why: &str) {
        let mut st = self.status();
        if st.error.as_deref() != Some(why) {
            tracing::warn!(list = %self.shown, error = %why, "blocklist not updated; the entries it had stay in use");
            st.error = Some(why.to_owned());
        }
    }

    async fn keep(list: Weak<Self>) {
        #[cfg(feature = "api-gateway")]
        let mut failures = 0;
        loop {
            let Some(l) = list.upgrade() else { return };
            let wait = match &l.source {
                Source::File(_) => FILE_INTERVAL,
                #[cfg(feature = "api-gateway")]
                Source::Urls(_) => l.due(failures),
                #[cfg(not(feature = "api-gateway"))]
                Source::Urls(_) => return,
            };
            drop(l);
            tokio::time::sleep(wait).await;
            let Some(l) = list.upgrade() else { return };
            match &l.source {
                Source::File(_) => {
                    let _ = tokio::task::spawn_blocking(move || match &l.source {
                        Source::File(p) => l.read_file(p),
                        Source::Urls(_) => Ok(()),
                    })
                    .await;
                }
                #[cfg(feature = "api-gateway")]
                Source::Urls(urls) => match l.fetch(urls).await {
                    Ok(()) => failures = 0,
                    Err(e) => {
                        failures += 1;
                        l.failed(&e);
                    }
                },
                #[cfg(not(feature = "api-gateway"))]
                Source::Urls(_) => return,
            }
        }
    }
}

#[cfg(feature = "api-gateway")]
impl List {
    /// How long until the next fetch, `failures` having failed in a row.
    fn due(&self, failures: usize) -> Duration {
        if failures > 0 {
            return Duration::from_secs(RETRY[failures.min(RETRY.len()) - 1]);
        }
        let Some(at) = self.status().updated_at else {
            return Duration::ZERO;
        };
        // A clock set back does not keep a list for longer than a day.
        let age = now_unix().saturating_sub(at);
        FETCH_INTERVAL.saturating_sub(Duration::from_secs(age))
    }

    /// The copy of an earlier run; none is no fault.
    fn read_copy(&self) {
        let Some(p) = self.copy.as_deref().filter(|p| p.exists()) else {
            return;
        };
        match read_bounded(p).and_then(|(t, at)| self.take(parse(&t, false)?, at)) {
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(list = %self.shown, error = %e, "the kept copy of a blocklist is not usable; it is fetched again")
            }
        }
    }

    async fn fetch(&self, urls: &[String]) -> Result<(), String> {
        // Built for each fetch, a day apart: it reads the system's roots.
        let client = tokio::task::spawn_blocking(|| {
            crate::api_gateway::outbound::Outbound::new(None, false)
        })
        .await
        .map_err(|e| e.to_string())??;
        let text = download(&client, urls).await?;
        let parsed = parse(&text, false)?;
        let (entries, skipped) = (parsed.entries, parsed.skipped);
        self.take(parsed, now_unix())?;
        tracing::info!(list = %self.shown, entries, skipped, "blocklist updated");
        if let Some(p) = self.copy.clone() {
            let kept = tokio::task::spawn_blocking(move || keep_copy(&p, text.as_bytes())).await;
            if let Ok(Err(e)) = kept {
                tracing::warn!(list = %self.shown, error = %e, "a fetched blocklist could not be saved; a restart fetches it again");
            }
        }
        Ok(())
    }
}

/// The parts of a list, one after the other. All of them or an error.
#[cfg(feature = "api-gateway")]
pub async fn download(
    client: &crate::api_gateway::outbound::Outbound,
    urls: &[String],
) -> Result<String, String> {
    use crate::api_gateway::outbound::{OutRequest, Target};
    let mut all = Vec::new();
    for url in urls {
        let target = Target::parse(url)?;
        let url = shown(url);
        let req = OutRequest {
            method: http::Method::GET,
            target: &target,
            headers: Vec::new(),
            body: None,
            max_body: MAX_BYTES - all.len().min(MAX_BYTES),
        };
        let (status, body) = tokio::time::timeout(FETCH_TIMEOUT, client.send(&req))
            .await
            .map_err(|_| format!("{url}: no answer within {} s", FETCH_TIMEOUT.as_secs()))?
            .map_err(|e| format!("{url}: {e}"))?;
        if status != http::StatusCode::OK {
            return Err(format!("{url} answered {status}"));
        }
        all.extend_from_slice(&body);
        all.push(b'\n');
    }
    String::from_utf8(all).map_err(|_| "the list is not text".into())
}

#[cfg(feature = "api-gateway")]
fn keep_copy(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(());
    };
    std::fs::create_dir_all(dir)?;
    crate::api_gateway::quota::write_atomically(dir, name, body)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A regular file's text and the time it was written. Storage that does not
/// answer is not waited for longer than [`crate::waiting::PATIENCE`].
fn read_bounded(path: &Path) -> Result<(String, u64), String> {
    crate::waiting::within(path, read_bounded_here).map_err(|e| e.to_string())?
}

fn read_bounded_here(path: &Path) -> Result<(String, u64), String> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A FIFO in its place cannot hold the reader.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut out = String::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > MAX_BYTES {
        return Err(format!("larger than {} MiB", MAX_BYTES >> 20));
    }
    let at = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Ok((out, at))
}

/// The compiled `blocklist`.
#[derive(Debug)]
pub struct Blocklist {
    lists: Box<[Arc<List>]>,
    widths: Arc<Widths>,
    own: Ranges,
    except: Networks,
    asns: Box<[u32]>,
    asn_db: Option<Arc<AsnDb>>,
    metrics: Arc<Metrics>,
}

impl Blocklist {
    /// `s` must have passed validation. Lists `before` had already are
    /// taken over with what they hold. `lenient`: a file that cannot be
    /// read is looked at again later instead of refusing the document (the
    /// stored one, at start). Blocking.
    pub fn prepare(
        s: &Settings,
        before: Option<&Self>,
        state_dir: Option<&Path>,
        asn_db: Option<Arc<AsnDb>>,
        metrics: Arc<Metrics>,
        lenient: bool,
    ) -> Result<Self, (String, String)> {
        let at = |field: &str| format!("blocklist.{field}");
        let widths = before.map_or_else(Arc::default, |b| b.widths.clone());
        let mut lists = Vec::with_capacity(s.sources.len());
        for (i, name) in s.sources.iter().enumerate() {
            let kept = before.and_then(|b| b.lists.iter().find(|l| *l.name == **name));
            lists.push(match kept {
                Some(l) => l.clone(),
                None => match List::open(name, state_dir, &widths) {
                    Ok(l) => Arc::new(l),
                    Err(e) if lenient => match List::unread(name, &e, &widths) {
                        Some(l) => Arc::new(l),
                        None => return Err((at(&format!("sources[{i}]")), e)),
                    },
                    Err(e) => return Err((at(&format!("sources[{i}]")), e)),
                },
            });
        }
        let own = s
            .addresses
            .iter()
            .map(|a| parse_cidr(a))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| (at("addresses"), e))?;
        let mut asns = s.asns.clone();
        asns.sort_unstable();
        if !asns.is_empty() && asn_db.is_none() {
            return Err((at("asns"), "needs the geoip.asn_database".into()));
        }
        Ok(Self {
            lists: lists.into_boxed_slice(),
            widths,
            own: Ranges::new(&own),
            except: Networks::parse(&s.except).map_err(|e| (at("except"), e))?,
            asns: asns.into_boxed_slice(),
            asn_db,
            metrics,
        })
    }

    /// Starts keeping the lists up to date; once per list.
    pub fn start(&self) {
        for l in &self.lists {
            l.task
                .get_or_init(|| tokio::spawn(List::keep(Arc::downgrade(l))));
        }
    }

    /// Whether a client at `ip` is refused; a refusal is counted.
    pub fn refuses(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let Some(list) = self.hit(ip) else {
            return false;
        };
        if self.except.contains(ip) {
            return false;
        }
        self.metrics.blocklist_refused(list);
        true
    }

    fn hit(&self, ip: IpAddr) -> Option<&str> {
        if self.own.contains(ip) {
            return Some("addresses");
        }
        if let Some(l) = self.lists.iter().find(|l| l.applies(ip)) {
            return Some(&l.shown);
        }
        let asn = self
            .asn_db
            .as_ref()
            .filter(|_| !self.asns.is_empty())?
            .asn(ip)?;
        self.asns.binary_search(&asn).is_ok().then_some("asns")
    }

    pub fn statuses(&self) -> Vec<Status> {
        self.lists
            .iter()
            .map(|l| {
                let mut st = l.status().clone();
                if l.left_out.load(Relaxed) {
                    st.error = Some(TOO_MUCH.into());
                }
                st
            })
            .collect()
    }
}

impl List {
    /// A file that could not be read yet.
    fn unread(name: &str, why: &str, widths: &Arc<Widths>) -> Option<Self> {
        let source = Source::parse(name).ok()?;
        matches!(source, Source::File(_)).then(|| {
            tracing::warn!(list = %shown(name), error = %why, "blocklist not read; it blocks nobody until it can be");
            Self {
                name: name.into(),
                shown: shown(name).into(),
                source,
                ranges: ArcSwap::default(),
                status: Mutex::new(Status {
                    source: shown(name).into_owned(),
                    error: Some(why.to_owned()),
                    ..Status::default()
                }),
                stamp: Mutex::new(None),
                copy: None,
                widths: widths.clone(),
                left_out: Arc::default(),
                task: OnceLock::new(),
            }
        })
    }

    /// Somebody else's list never shuts out private networks and this
    /// machine, whatever it says.
    fn applies(&self, ip: IpAddr) -> bool {
        if self.left_out.load(Relaxed) {
            return false;
        }
        #[cfg(feature = "api-gateway")]
        if matches!(self.source, Source::Urls(_)) && !crate::api_gateway::outbound::is_public(ip) {
            return false;
        }
        self.ranges.load().contains(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn ranges_hold_what_the_networks_do() {
        let nets = [
            "192.0.2.0/24",
            "192.0.2.64/26",
            "192.0.3.0/24",
            "198.51.100.7",
            "0.0.0.0/32",
            "255.255.255.255",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "ffff::/16",
        ];
        let entries: Vec<_> = nets.iter().map(|n| parse_cidr(n).expect("cidr")).collect();
        let (r, slow) = (
            Ranges::new(&entries),
            Networks::parse(&nets).expect("parses"),
        );
        for a in [
            "0.0.0.0",
            "0.0.0.1",
            "192.0.1.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.0.3.255",
            "192.0.4.0",
            "198.51.100.6",
            "198.51.100.7",
            "198.51.100.8",
            "255.255.255.254",
            "255.255.255.255",
            "::",
            "2001:db7:ffff::",
            "2001:db8::",
            "2001:db8:ffff:ffff::1",
            "2001:db9::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(r.contains(ip(a)), slow.contains(ip(a)), "{a}");
        }
        assert!(Ranges::new(&[parse_cidr("0.0.0.0/0").expect("cidr")]).contains(ip("9.9.9.9")));
        assert!(!Ranges::default().contains(ip("9.9.9.9")));
    }

    #[test]
    fn fetched_lists_are_counted_together() {
        let widths = Widths::default();
        let of = |nets: &[&str]| {
            let nets: Vec<_> = nets.iter().map(|n| parse_cidr(n).expect("cidr")).collect();
            Ranges::new(&nets).width()
        };
        let wide = of(&[
            "20.0.0.0/8",
            "21.0.0.0/8",
            "22.0.0.0/8",
            "23.0.0.0/8",
            "24.0.0.0/8",
            "25.0.0.0/8",
            "26.0.0.0/8",
            "27.0.0.0/8",
        ]);
        let (a, b, c) = <(Arc<_>, Arc<_>, Arc<_>)>::default();
        let out = || [&a, &b, &c].map(|l: &Arc<AtomicBool>| l.load(Relaxed));
        assert!(!wide.too_much());
        assert!(widths.take("a", wide, &a).is_ok());
        assert!(widths.take("b", of(&["198.51.100.0/24"]), &b).is_ok());
        assert!(widths.take("a", wide, &a).is_ok(), "the same list again");
        // What grows too wide keeps what it had, and moves no other.
        assert!(widths.take("b", wide, &b).is_err());
        assert!(widths.take("c", wide, &c).is_err());
        assert!(widths.take("c", of(&["2a00::/12"]), &c).is_err());
        assert_eq!(out(), [false; 3]);
        // Whichever comes first, the widest is the one left out.
        let less = of(&[
            "30.0.0.0/8",
            "31.0.0.0/8",
            "32.0.0.0/8",
            "33.0.0.0/8",
            "34.0.0.0/8",
            "35.0.0.0/8",
            "36.0.0.0/8",
        ]);
        assert!(widths.take("c", less, &c).is_ok());
        assert_eq!(out(), [true, false, false]);
        widths.forget("c");
        assert_eq!(out(), [false; 3]);
        widths.forget("a");
        assert!(widths.take("b", wide, &b).is_ok());
    }

    #[test]
    fn lists_are_read_in_the_formats_they_come_in() {
        let drop_json = concat!(
            "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL256894\",\"rir\":\"apnic\"}\n",
            "{\"cidr\":\"2a06:e480::/29\",\"sblid\":\"SBL301771\",\"rir\":\"ripencc\"}\n",
            "{\"type\":\"metadata\",\"timestamp\":1797940800,\"size\":2,\"records\":2,\"copyright\":\"(c)\"}\n",
        );
        let p = parse(drop_json, false).expect("reads");
        assert_eq!((p.entries, p.skipped), (2, 0));
        assert!(p.ranges.contains(ip("1.10.31.255")) && p.ranges.contains(ip("2a06:e487::1")));
        let text =
            "; a remark\r\n1.10.16.0/20 ; SBL256894\r\n\r\n# x\r\n203.0.113.9\r\n5.6.7.8,bot\r\n";
        let p = parse(text, false).expect("reads");
        assert_eq!((p.entries, p.skipped), (3, 0));
        assert!(p.ranges.contains(ip("203.0.113.9")) && p.ranges.contains(ip("5.6.7.8")));
    }

    /// An error page, an empty answer or a network that covers a good part
    /// of the internet never becomes a list.
    #[test]
    fn what_is_not_a_list_is_refused() {
        for bad in [
            "",
            "# only remarks\n",
            "<html>\n<body>\nnot found\n",
            "{\"error\":1}\n",
        ] {
            assert!(parse(bad, false).is_err(), "{bad:?}");
        }
        let p = parse(
            "0.0.0.0/0\n::/0\n10.0.0.0/7\n203.0.113.9\n198.51.100.1\n192.0.2.1\n",
            false,
        )
        .expect("reads");
        assert_eq!((p.entries, p.skipped), (3, 3));
        assert!(!p.ranges.contains(ip("9.9.9.9")));
        // The operator's own file may be empty and may block everything.
        assert_eq!(parse("# none yet\n", true).expect("reads").entries, 0);
        assert_eq!(parse("0.0.0.0/0\n", true).expect("reads").entries, 1);
        // Many entries that are each narrow enough are no way around it.
        let nets = |v4: std::ops::Range<u32>, v6: std::ops::Range<u32>| {
            let v4 = v4.map(|i| format!("{}.0.0.0/8\n", 11 + i));
            let v6 = v6.map(|i| format!("{:x}::/16\n", 0x2400 + i));
            v4.chain(v6).collect::<String>()
        };
        assert!(parse(&nets(0..13, 0..8), false).is_ok());
        assert!(parse(&nets(0..14, 0..1), false).is_err());
        assert!(parse(&nets(0..1, 0..9), false).is_err());
        assert!(parse(&nets(0..14, 0..9), true).is_ok());
        // Addresses no client of the internet has do not count.
        let bogons = "10.0.0.0/8\n127.0.0.0/8\n0.0.0.0/8\n";
        let high: String = (224..256).map(|i| format!("{i}.0.0.0/8\n")).collect();
        assert!(parse(&format!("{bogons}{high}"), false).is_ok());
        assert!(parse("hello\n", true).is_err());
    }
}
