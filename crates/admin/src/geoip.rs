//! Automatic updates of the country database (DB-IP Lite Country, CC BY 4.0).
//!
//! When the setting is on, the panel keeps `dbip-country-lite-YYYY-MM.mmdb`
//! in its geoip directory (one the gateway's account can read) and points
//! the gateway's `geoip.database` at the newest one through the same
//! versioned path as any other change: record, validate, apply, audit. The
//! file is fetched on start and then daily, only when the installed one is
//! older than the current UTC month; DB-IP publishes a month's file on
//! its first day, so a 404 falls back to the previous month.
//!
//! The URL is built here from the date alone, never from input. Limits: the
//! compressed answer, the decompressed file, a deadline, TLS with the
//! bundled roots, no redirects at all (a redirect to another host is just
//! an answer other than 200). A file is written beside its place, flushed,
//! checked (a MaxMind DB with country records that answers 8.8.8.8) and
//! only then renamed; the previous file stays until the gateway has
//! accepted the new one. Any failure keeps the running database and is
//! recorded for the panel; the next try is a day later.

use crate::outbound::{self, Endpoint, GetError};
use crate::store::{Store, now};
use crate::versions::{self, ApplyError};
use crate::web::State;
use rustls::ClientConfig;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// What the data is and under which licence (shown in the panel).
pub const SOURCE: &str = "DB-IP Lite Country (CC BY 4.0)";
/// The attribution DB-IP asks for where its data is used.
pub const ATTRIBUTION_TEXT: &str = "IP geolocation by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";
/// The free downloads.
pub const DEFAULT_BASE: &str = "https://download.db-ip.com/free/";

/// The compressed answer.
pub const MAX_COMPRESSED: usize = 64 << 20;
/// The decompressed file.
pub const MAX_DECOMPRESSED: u64 = 256 << 20;
/// The largest file the gateway reads (see its `MAX_DATABASE_BYTES`).
const MAX_GATEWAY_FILE: u64 = 128 << 20;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
/// A scheduled check is due this long after the last one.
pub const INTERVAL_SECS: i64 = 24 * 3600;
/// How often the schedule looks at the clock.
const TICK: Duration = Duration::from_secs(3600);
/// Seconds between two "Update now" requests.
pub const UPDATE_NOW_WINDOW: i64 = 300;

const FILE_PREFIX: &str = "dbip-country-lite-";
const FILE_SUFFIX: &str = ".mmdb";

pub const KEY_ENABLED: &str = "geoip_auto_update";
const KEY_LAST_CHECK: &str = "geoip_last_check";
const KEY_LAST_ERROR: &str = "geoip_last_error";

/// A calendar month in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Month {
    pub year: i32,
    pub month: u32,
}

impl Month {
    /// The month of a Unix time.
    pub fn of(ts: i64) -> Self {
        // Days since the epoch to a civil date (Hinnant's algorithm).
        let z = ts.div_euclid(86_400) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        Self {
            year: y as i32,
            month: m as u32,
        }
    }

    pub fn previous(self) -> Self {
        if self.month == 1 {
            Self {
                year: self.year - 1,
                month: 12,
            }
        } else {
            Self {
                year: self.year,
                month: self.month - 1,
            }
        }
    }

    /// `YYYY-MM` back to a month.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 7 || b[4] != b'-' {
            return None;
        }
        if !b[..4].iter().chain(&b[5..]).all(u8::is_ascii_digit) {
            return None;
        }
        let year: i32 = s[..4].parse().ok()?;
        let month: u32 = s[5..].parse().ok()?;
        ((1..=12).contains(&month) && year >= 2000).then_some(Self { year, month })
    }

    /// The download's name, built from the date only.
    fn download_name(self) -> String {
        format!("{FILE_PREFIX}{self}{FILE_SUFFIX}.gz")
    }

    fn file_name(self) -> String {
        format!("{FILE_PREFIX}{self}{FILE_SUFFIX}")
    }
}

impl std::fmt::Display for Month {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}", self.year, self.month)
    }
}

/// The month a file name (not a path) holds, if it is one of ours.
fn month_of_file(name: &str) -> Option<Month> {
    Month::parse(name.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?)
}

/// Whether `name` is a file name the panel gives the databases it
/// downloads (`dbip-country-lite-YYYY-MM.mmdb`).
pub fn is_database_name(name: &str) -> bool {
    month_of_file(name).is_some()
}

/// The panel's updater: where files go, where they come from, and the lock
/// that keeps two runs apart.
pub struct Updater {
    dir: Option<PathBuf>,
    endpoint: Endpoint,
    tls: Arc<ClientConfig>,
    max_compressed: usize,
    max_unpacked: u64,
    running: tokio::sync::Mutex<()>,
    wake: tokio::sync::Notify,
}

impl std::fmt::Debug for Updater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updater").field("dir", &self.dir).finish()
    }
}

impl Updater {
    fn build(dir: Option<PathBuf>, endpoint: Endpoint) -> Self {
        Self {
            dir,
            endpoint,
            tls: Arc::new(outbound::client_config()),
            max_compressed: MAX_COMPRESSED,
            max_unpacked: MAX_DECOMPRESSED,
            running: tokio::sync::Mutex::new(()),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// No directory: automatic updates are not available.
    pub fn off() -> Self {
        Self::build(None, default_endpoint())
    }

    /// Files go to `dir` (absolute; the gateway's account must be able to
    /// read it), fetched from DB-IP.
    pub fn new(dir: PathBuf) -> Result<Self, String> {
        Self::with_base(dir, DEFAULT_BASE)
    }

    /// As [`Updater::new`] from another server (tests, a mirror): `https://`,
    /// or `http://` to this machine.
    pub fn with_base(dir: PathBuf, base: &str) -> Result<Self, String> {
        if !dir.is_absolute() {
            return Err("--geoip-dir: an absolute path".into());
        }
        let endpoint = outbound::parse(base, "geoip source")?;
        Ok(Self::build(Some(dir), endpoint))
    }

    /// Smaller limits than the defaults (tests; never larger).
    #[must_use]
    pub fn with_limits(mut self, compressed: usize, unpacked: u64) -> Self {
        self.max_compressed = compressed.min(MAX_COMPRESSED);
        self.max_unpacked = unpacked.min(MAX_DECOMPRESSED);
        self
    }

    pub fn available(&self) -> bool {
        self.dir.is_some()
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Asks the schedule to look now (the setting was turned on).
    pub fn wake(&self) {
        self.wake.notify_one();
    }
}

fn default_endpoint() -> Endpoint {
    Endpoint {
        tls: true,
        host: "download.db-ip.com".into(),
        port: 443,
        path: "/free/".into(),
    }
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Outcome {
    /// The month now installed.
    pub month: String,
    /// A file was downloaded and put in place.
    pub downloaded: bool,
    /// The gateway's configuration now names the file (applied).
    pub applied: bool,
}

/// Why an update did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Another update is running.
    Busy,
    /// Automatic updates are not set up (no `--geoip-dir`).
    Unavailable,
    Failed(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("an update is already running"),
            Self::Unavailable => f.write_str(
                "automatic updates are not set up: start the panel with --geoip-dir (a directory the gateway can read)",
            ),
            Self::Failed(m) => f.write_str(m),
        }
    }
}

impl From<String> for Failure {
    fn from(m: String) -> Self {
        Self::Failed(m)
    }
}

// ---- Settings ----

pub async fn enabled(store: &Store) -> bool {
    matches!(store.setting(KEY_ENABLED).await, Ok(Some(v)) if v == "on")
}

pub async fn set_enabled(store: &Store, on: bool) -> crate::store::Result<()> {
    store
        .set_setting(KEY_ENABLED, if on { "on" } else { "off" })
        .await
}

async fn number(store: &Store, key: &str) -> Option<i64> {
    store.setting(key).await.ok().flatten()?.parse().ok()
}

/// What the panel shows.
pub async fn status(st: &State) -> serde_json::Value {
    let store = &st.store;
    let on = enabled(store).await;
    let last_check = number(store, KEY_LAST_CHECK).await;
    let last_error = store
        .setting(KEY_LAST_ERROR)
        .await
        .ok()
        .flatten()
        .filter(|e| !e.is_empty());
    let installed = st.geoip.dir().and_then(|d| installed(d).first().copied());
    let configured = configured_path(store).await;
    let path = configured.clone().or_else(|| {
        let d = st.geoip.dir()?;
        installed.map(|m| d.join(m.file_name()).display().to_string())
    });
    let dbip = configured
        .as_deref()
        .and_then(|p| Path::new(p).file_name()?.to_str().map(str::to_owned))
        .is_some_and(|n| month_of_file(&n).is_some());
    let managed = on && st.geoip.available();
    let next_check = on.then(|| last_check.map_or_else(now, |t| t + INTERVAL_SECS));
    serde_json::json!({
        "enabled": on,
        "available": st.geoip.available(),
        "source": SOURCE,
        "installed_month": installed.map(|m| m.to_string()),
        "path": path,
        "managed": managed,
        "last_check": last_check,
        "last_error": last_error,
        "next_check": next_check,
        // The data is DB-IP's whenever one of our files is the database.
        "attribution": (dbip || (on && installed.is_some())).then(|| serde_json::json!({
            "text": ATTRIBUTION_TEXT,
            "url": ATTRIBUTION_URL,
        })),
    })
}

/// `geoip.database` of the version the panel last applied or adopted.
async fn configured_path(store: &Store) -> Option<String> {
    let id = store.current_version().await.ok().flatten()?;
    let doc = store.version_document(id).await.ok().flatten()?;
    let v: serde_json::Value = serde_json::from_str(&doc).ok()?;
    v.get("geoip")?.get("database")?.as_str().map(str::to_owned)
}

// ---- Files ----

/// The months installed in `dir`, newest first.
fn installed(dir: &Path) -> Vec<Month> {
    let mut found: Vec<Month> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            // Regular, non-empty files only (never a link someone left).
            std::fs::symlink_metadata(e.path()).is_ok_and(|m| m.is_file() && m.len() > 0)
        })
        .filter_map(|e| month_of_file(e.file_name().to_str()?))
        .collect();
    found.sort_unstable_by(|a, b| b.cmp(a));
    found
}

/// Keeps the two newest of our files (the new one and the one before);
/// older ones and leftover temporary files go.
fn prune(dir: &Path) {
    for m in installed(dir).into_iter().skip(2) {
        let _ = std::fs::remove_file(dir.join(m.file_name()));
    }
    clean_temporary(dir);
}

fn clean_temporary(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(".tmp-"))
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Checks a database the way the gateway will use it: a MaxMind DB that
/// verifies, with country records, answering 8.8.8.8 with a two-letter code.
/// Blocking.
pub fn validate(path: &Path) -> Result<(), String> {
    use maxminddb::PathElement;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open the download: {e}"))?;
    let len = file
        .metadata()
        .map_err(|e| format!("cannot read the download: {e}"))?
        .len();
    if len > MAX_GATEWAY_FILE {
        return Err("the database is larger than the gateway reads (128 MiB)".into());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(MAX_GATEWAY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read the download: {e}"))?;
    let reader = maxminddb::Reader::from_source(bytes)
        .map_err(|e| format!("the download is not a MaxMind DB (.mmdb) file: {e}"))?;
    reader
        .verify()
        .map_err(|e| format!("the downloaded database is damaged: {e}"))?;
    const PATHS: [&[PathElement<'static>]; 3] = [
        &[PathElement::Key("country"), PathElement::Key("iso_code")],
        &[
            PathElement::Key("registered_country"),
            PathElement::Key("iso_code"),
        ],
        &[PathElement::Key("country_code")],
    ];
    let probe: std::net::IpAddr = std::net::Ipv4Addr::new(8, 8, 8, 8).into();
    let found = reader
        .lookup(probe)
        .map_err(|e| format!("the downloaded database cannot be searched: {e}"))?;
    let code = found.has_data().then_some(()).and_then(|()| {
        PATHS
            .iter()
            .find_map(|p| found.decode_path::<&str>(p).ok().flatten())
    });
    match code {
        Some(c) if c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) => Ok(()),
        _ => Err(format!(
            "the downloaded database has no country records (type {})",
            reader.metadata().database_type
        )),
    }
}

/// The mode of every database file the panel puts in its folder: the
/// gateway runs as another account and reads it. The installer hands kept
/// files back with it too.
pub const DATABASE_MODE: u32 = 0o644;

/// Unpacks `gz` next to its final place, checks it and renames it. The old
/// file is untouched unless the new one is sound. Blocking.
fn install_file(dir: &Path, month: Month, gz: &[u8], max_unpacked: u64) -> Result<PathBuf, String> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("no randomness: {e}"))?;
    let tmp = dir.join(format!(".tmp-{}", hex::encode(rnd)));
    let result = write_checked(&tmp, gz, max_unpacked).and_then(|()| {
        let target = dir.join(month.file_name());
        std::fs::rename(&tmp, &target)
            .map_err(|e| format!("cannot put {} in place: {e}", target.display()))?;
        // Make the rename durable.
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(target)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_checked(tmp: &Path, gz: &[u8], max_unpacked: u64) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(DATABASE_MODE);
    }
    let mut out = o
        .open(tmp)
        .map_err(|e| format!("cannot write in the geoip directory: {e}"))?;
    let mut dec = flate2::read::GzDecoder::new(gz).take(max_unpacked + 1);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = dec
            .read(&mut buf)
            .map_err(|e| format!("the download is not valid gzip: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_unpacked {
            return Err(format!(
                "the download is larger than {} MiB unpacked",
                max_unpacked >> 20
            ));
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("cannot write the database: {e}"))?;
    }
    if total == 0 {
        return Err("the download is empty".into());
    }
    out.sync_all()
        .map_err(|e| format!("cannot write the database: {e}"))?;
    drop(out);
    validate(tmp)?;
    // The service's umask may have narrowed the creation mode; the gateway
    // runs as another account and must read the file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(DATABASE_MODE))
            .map_err(|e| format!("cannot set the database's mode: {e}"))?;
    }
    Ok(())
}

async fn download(u: &Updater, month: Month) -> Result<bytes::Bytes, GetError> {
    outbound::get_typed(
        &u.endpoint,
        &u.tls,
        &month.download_name(),
        &[],
        u.max_compressed,
        DOWNLOAD_TIMEOUT,
    )
    .await
}

async fn put_in_place(
    u: &Updater,
    dir: &Path,
    month: Month,
    gz: bytes::Bytes,
) -> Result<PathBuf, String> {
    let dir = dir.to_owned();
    let max = u.max_unpacked;
    tokio::task::spawn_blocking(move || install_file(&dir, month, &gz, max))
        .await
        .map_err(|e| format!("the install task failed: {e}"))?
}

// ---- The run ----

/// Checks for a newer database now. `wait`: queue behind a running update
/// (the schedule) instead of refusing (a request).
pub async fn run(st: &State, who: &str, ip: &str, wait: bool) -> Result<Outcome, Failure> {
    let u = &st.geoip;
    let Some(dir) = u.dir() else {
        return Err(Failure::Unavailable);
    };
    let _guard = if wait {
        u.running.lock().await
    } else {
        u.running.try_lock().map_err(|_| Failure::Busy)?
    };
    let result = run_locked(st, dir, who, ip, Month::of(now())).await;
    let _ = st
        .store
        .set_setting(KEY_LAST_CHECK, &now().to_string())
        .await;
    let _ = st
        .store
        .set_setting(
            KEY_LAST_ERROR,
            result.as_ref().err().map_or("", String::as_str),
        )
        .await;
    match &result {
        Ok(o) => {
            tracing::info!(month = %o.month, downloaded = o.downloaded, applied = o.applied, "country database checked")
        }
        Err(e) => {
            tracing::warn!(error = %e, "country database update failed; the running database is kept")
        }
    }
    result.map_err(Failure::Failed)
}

async fn run_locked(
    st: &State,
    dir: &Path,
    who: &str,
    ip: &str,
    current: Month,
) -> Result<Outcome, String> {
    let dir_owned = dir.to_owned();
    let have = tokio::task::spawn_blocking(move || {
        clean_temporary(&dir_owned);
        installed(&dir_owned)
    })
    .await
    .map_err(|e| e.to_string())?;
    let newest = have.first().copied();

    // Which month to fetch, if any.
    let mut downloaded: Option<(Month, PathBuf)> = None;
    if newest != Some(current) {
        let attempt = async |m: Month| -> Result<Result<PathBuf, ()>, String> {
            match download(&st.geoip, m).await {
                Ok(gz) => put_in_place(&st.geoip, dir, m, gz).await.map(Ok),
                // The month's file is published on its first day.
                Err(GetError::Status(404, _)) => Ok(Err(())),
                Err(e) => Err(e.to_string()),
            }
        };
        match attempt(current).await? {
            Ok(p) => downloaded = Some((current, p)),
            Err(()) => {
                let prev = current.previous();
                if newest >= Some(prev) {
                    // Nothing newer is published yet.
                } else {
                    match attempt(prev).await? {
                        Ok(p) => downloaded = Some((prev, p)),
                        Err(()) => {
                            return Err(format!(
                                "DB-IP has no database for {current} or {prev} (404)"
                            ));
                        }
                    }
                }
            }
        }
    }

    let month = downloaded
        .as_ref()
        .map(|d| d.0)
        .or(newest)
        .ok_or_else(|| "no database is installed and none could be fetched".to_owned())?;
    let path = dir.join(month.file_name());
    let applied = match point_config(st, dir, &path, month, who, ip).await {
        Ok(a) => a,
        Err(e) => {
            // The gateway did not take the new file: remove it so the old
            // database stays the only one, and try again tomorrow.
            if downloaded.is_some() {
                let _ = std::fs::remove_file(&path);
            }
            return Err(e);
        }
    };
    let dir2 = dir.to_owned();
    let _ = tokio::task::spawn_blocking(move || prune(&dir2)).await;
    if downloaded.is_some() {
        st.store
            .audit(
                who,
                "geoip.downloaded",
                &month.to_string(),
                serde_json::json!({"source": SOURCE, "applied": applied}),
                ip,
            )
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(Outcome {
        month: month.to_string(),
        downloaded: downloaded.is_some(),
        applied,
    })
}

/// Makes the gateway's configuration name `path`, when that is wanted:
/// automatic updates are on, or the configuration already names one of our
/// files (so a database the operator set up themselves is never replaced
/// behind their back). `Ok(false)`: nothing to change.
async fn point_config(
    st: &State,
    dir: &Path,
    path: &Path,
    month: Month,
    who: &str,
    ip: &str,
) -> Result<bool, String> {
    let want = path
        .to_str()
        .ok_or_else(|| "the geoip directory is not valid UTF-8".to_owned())?;
    let on = enabled(&st.store).await;
    for _ in 0..2 {
        versions::adopt_running(&st.store, &st.gateway)
            .await
            .map_err(|e| e.to_string())?;
        let base = st
            .store
            .current_version()
            .await
            .map_err(|e| e.to_string())?;
        let doc = match base {
            Some(id) => st
                .store
                .version_document(id)
                .await
                .map_err(|e| e.to_string())?,
            None => None,
        };
        let mut doc: serde_json::Value = doc
            .as_deref()
            .and_then(|d| serde_json::from_str(d).ok())
            .ok_or_else(|| "the gateway has no configuration to update yet".to_owned())?;
        let existing = doc
            .get("geoip")
            .and_then(|g| g.get("database"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        if existing.as_deref() == Some(want) {
            return Ok(false);
        }
        let ours = existing.as_deref().is_some_and(|p| {
            Path::new(p).parent() == Some(dir)
                && Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| month_of_file(n).is_some())
        });
        if !on && !ours {
            return Ok(false);
        }
        let Some(o) = doc.as_object_mut() else {
            return Err("the gateway's configuration is not an object".into());
        };
        o.insert("geoip".into(), serde_json::json!({"database": want}));
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let note = format!("geoip database updated to {month}");
        match versions::apply(&st.store, &st.gateway, &text, base, who, &note).await {
            Ok(_) => {
                st.store
                    .audit(
                        who,
                        "geoip.updated",
                        &note,
                        serde_json::json!({"month": month.to_string()}),
                        ip,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(true);
            }
            // Someone applied another version meanwhile: look again.
            Err(ApplyError::Conflict { .. }) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("the configuration kept changing; try again later".into())
}

/// The daily schedule: on start (after a short wait for the gateway), when
/// the setting is turned on, and once a day while it is on.
pub async fn schedule(st: Arc<State>) {
    if !st.geoip.available() {
        return;
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut force = true;
    loop {
        if enabled(&st.store).await {
            let due = number(&st.store, KEY_LAST_CHECK)
                .await
                .is_none_or(|t| now() - t >= INTERVAL_SECS - 60);
            if force || due {
                let _ = run(&st, "system", "", true).await;
            }
        }
        force = false;
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            () = st.geoip.wake.notified() => force = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn months_come_from_utc_time() {
        assert_eq!(Month::of(0).to_string(), "1970-01");
        // 2026-12-12 and the last and first second around the turn.
        assert_eq!(Month::of(1_797_000_000).to_string(), "2026-12");
        assert_eq!(Month::of(1_796_083_199).to_string(), "2026-11");
        assert_eq!(Month::of(1_798_761_599).to_string(), "2026-12");
        assert_eq!(Month::of(1_798_761_600).to_string(), "2027-01");
        // A leap day.
        assert_eq!(Month::of(1_709_164_800).to_string(), "2024-02");
        assert_eq!(Month::of(1_709_251_199).to_string(), "2024-02");
        assert_eq!(Month::of(1_709_251_200).to_string(), "2024-03");
    }

    #[test]
    fn the_previous_month_wraps_the_year() {
        let m = Month::parse("2027-01").unwrap();
        assert_eq!(m.previous().to_string(), "2026-12");
        assert_eq!(
            Month::parse("2026-12").unwrap().previous().to_string(),
            "2026-11"
        );
    }

    #[test]
    fn download_names_are_built_from_the_date_only() {
        let m = Month::parse("2026-12").unwrap();
        assert_eq!(m.download_name(), "dbip-country-lite-2026-12.mmdb.gz");
        assert_eq!(m.file_name(), "dbip-country-lite-2026-12.mmdb");
    }

    #[test]
    fn only_our_file_names_are_recognized() {
        assert_eq!(
            month_of_file("dbip-country-lite-2026-12.mmdb"),
            Month::parse("2026-12")
        );
        for bad in [
            "dbip-country-lite-2026-13.mmdb",
            "dbip-country-lite-2026-1.mmdb",
            "dbip-country-lite-2026-12.mmdb.gz",
            "dbip-city-lite-2026-12.mmdb",
            "../dbip-country-lite-2026-12.mmdb",
            "dbip-country-lite-+026-12.mmdb",
            ".tmp-abc",
            "",
        ] {
            assert_eq!(month_of_file(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod real_database {
    /// With `PLOYRIX_TEST_DBIP=/path/to/dbip-country-lite-YYYY-MM.mmdb` set,
    /// the real file passes the same check a download passes.
    #[test]
    fn a_real_dbip_file_validates_when_one_is_given() {
        let Ok(p) = std::env::var("PLOYRIX_TEST_DBIP") else {
            return;
        };
        super::validate(std::path::Path::new(&p)).expect("a real DB-IP file");
    }
}
