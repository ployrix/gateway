//! Memory-aware load shedding (`limits.memory_shedding`).
//!
//! A sampler reads the process's memory use at an interval: the cgroup v2
//! working set (`memory.current` less the inactive file cache from
//! `memory.stat`, what the kernel cannot reclaim cheaply) against
//! the smallest `memory.max` of the cgroup and those above it, or, without
//! one, the resident set against the host's memory (or a configured limit).
//! Crossing the high watermark turns shedding on; it turns off only at the
//! low watermark. Requests read one atomic flag, and only when shedding is
//! configured.

use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// One measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub used: u64,
    pub limit: u64,
    /// `cgroup`, `rss` or `configured` (the limit came from the document).
    pub source: &'static str,
}

/// Where readings come from (a trait so tests can inject them).
pub trait Source: Send + 'static {
    fn read(&mut self) -> Option<Reading>;
}

/// The shedding state shared by the sampler, the request path and the
/// cache. The same object for the life of the gateway.
#[derive(Debug, Default)]
pub struct Pressure {
    shedding: AtomicBool,
    used: AtomicU64,
    limit: AtomicU64,
}

impl Pressure {
    /// Whether new requests are refused now.
    #[inline]
    pub fn shedding(&self) -> bool {
        self.shedding.load(Ordering::Relaxed)
    }

    /// The last reading's use and limit in bytes (0 before the first).
    pub fn usage(&self) -> (u64, u64) {
        (
            self.used.load(Ordering::Relaxed),
            self.limit.load(Ordering::Relaxed),
        )
    }

    /// Takes a reading through the watermarks and returns whether the
    /// state changed.
    pub fn observe(&self, r: Reading, high_percent: u8, low_percent: u8) -> bool {
        self.used.store(r.used, Ordering::Relaxed);
        self.limit.store(r.limit, Ordering::Relaxed);
        let was = self.shedding();
        let now = next_state(was, r.used, r.limit, high_percent, low_percent);
        if now != was {
            self.shedding.store(now, Ordering::Relaxed);
        }
        now != was
    }

    /// Back to normal (shedding turned off in the document).
    pub fn clear(&self) {
        self.shedding.store(false, Ordering::Relaxed);
        self.used.store(0, Ordering::Relaxed);
        self.limit.store(0, Ordering::Relaxed);
    }
}

/// Hysteresis: on at `high` percent or more, off at `low` percent or less,
/// unchanged in between. A zero limit never sheds.
pub fn next_state(shedding: bool, used: u64, limit: u64, high: u8, low: u8) -> bool {
    if limit == 0 {
        return false;
    }
    // In per-mille of the limit, without overflow for any u64.
    let permille = (u128::from(used) * 1000 / u128::from(limit)).min(1_000_000) as u64;
    if shedding {
        permille > u64::from(low) * 10
    } else {
        permille >= u64::from(high) * 10
    }
}

/// A small file of `/proc` or a cgroup, opened once and read from its start
/// each time: a reading then needs no new file descriptor, which a flood of
/// connections can leave none of.
#[derive(Debug)]
struct Kept {
    path: PathBuf,
    file: Option<File>,
}

impl Kept {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: None,
        }
    }

    fn read(&mut self) -> std::io::Result<String> {
        let f = match &mut self.file {
            Some(f) => f,
            None => self.file.insert(File::open(&self.path)?),
        };
        let mut text = String::new();
        let read = f.rewind().and_then(|()| f.read_to_string(&mut text));
        if let Err(e) = read {
            self.file = None;
            return Err(e);
        }
        Ok(text)
    }
}

/// Where this process's memory is accounted.
#[derive(Debug)]
struct Cgroup {
    current: Kept,
    stat: Kept,
    max: Kept,
    /// `memory.max` of the cgroups above it that can be seen: their limits
    /// hold for this process too (`MemoryMax=` on a systemd slice).
    above: Vec<Kept>,
}

impl Cgroup {
    fn at(dir: &Path, root: &Path) -> Self {
        Self {
            current: Kept::new(dir.join("memory.current")),
            stat: Kept::new(dir.join("memory.stat")),
            max: Kept::new(dir.join("memory.max")),
            above: above(dir, root).into_iter().map(Kept::new).collect(),
        }
    }

    /// The working set, and the smallest limit up to the root (`None`: no
    /// limit anywhere).
    fn read(&mut self) -> std::io::Result<Option<(u64, Option<u64>)>> {
        let current = self.current.read()?;
        let stat = self.stat.read()?;
        let mut limit = parse_max(&self.max.read()?);
        for above in &mut self.above {
            limit = match (limit, parse_max(&above.read()?)) {
                (Some(Some(a)), Some(Some(b))) => Some(Some(a.min(b))),
                (Some(a), Some(b)) => Some(a.or(b)),
                _ => None,
            };
        }
        let inactive = stat_field(&stat, "inactive_file").unwrap_or(0);
        Ok(current
            .trim()
            .parse::<u64>()
            .ok()
            .zip(limit)
            .map(|(current, limit)| (current.saturating_sub(inactive), limit)))
    }
}

/// Readings from Linux: the cgroup v2 the process is in, else the resident
/// set. `limit` replaces the detected limit when set.
#[derive(Debug)]
pub struct SystemSource {
    proc_cgroup: PathBuf,
    root: PathBuf,
    /// `None` until it could be looked up, and again once it is gone.
    cgroup: Option<Option<Cgroup>>,
    status: Kept,
    meminfo: Kept,
    limit: Option<u64>,
}

impl SystemSource {
    pub fn new(limit: Option<u64>) -> Self {
        Self::at("/proc/self/cgroup".into(), "/sys/fs/cgroup".into(), limit)
    }

    fn at(proc_cgroup: PathBuf, root: PathBuf, limit: Option<u64>) -> Self {
        Self {
            proc_cgroup,
            root,
            cgroup: None,
            status: Kept::new("/proc/self/status"),
            meminfo: Kept::new("/proc/meminfo"),
            limit,
        }
    }
}

/// `ENODEV`: what reading a file of a removed cgroup says.
const NO_SUCH_DEVICE: i32 = 19;

impl Source for SystemSource {
    /// A file of the cgroup that cannot be read fails the reading: taken for
    /// "no limit", it would end shedding when it is needed most.
    fn read(&mut self) -> Option<Reading> {
        let cgroup = match &mut self.cgroup {
            Some(c) => c,
            None => {
                let dir = cgroup_dir(&self.proc_cgroup, &self.root).ok()?;
                self.cgroup
                    .insert(dir.map(|dir| Cgroup::at(&dir, &self.root)))
            }
        };
        if let Some(g) = cgroup {
            let (used, found) = match g.read() {
                Ok(r) => r?,
                Err(e) => {
                    // Gone: the process was moved, or memory is no longer
                    // accounted there. The next reading looks anew.
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(NO_SUCH_DEVICE)
                    {
                        self.cgroup = None;
                    }
                    return None;
                }
            };
            // The process's own use, also against a limit it shares: what
            // its neighbours use is not for it to refuse requests over.
            let limit = match (self.limit, found) {
                (Some(l), _) => Some((l, "configured")),
                (None, found) => found.map(|l| (l, "cgroup")),
            };
            if let Some((limit, source)) = limit {
                return Some(Reading {
                    used,
                    limit,
                    source,
                });
            }
            // No limit anywhere: measure the process against the host.
        }
        let used = rss(&self.status.read().ok()?)?;
        let (limit, source) = match self.limit {
            Some(l) => (l, "configured"),
            None => (
                self.meminfo
                    .read()
                    .ok()
                    .and_then(|s| mem_total(&s))
                    .or_else(host_memory)?,
                "rss",
            ),
        };
        Some(Reading {
            used,
            limit,
            source,
        })
    }
}

/// The memory this process may use, in bytes: the limit of its cgroup, else
/// the host's memory.
pub fn limit() -> Option<u64> {
    // Without cgroup v2 there may be a limit in the place of the first.
    let v1 = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes").ok();
    let v1 = v1.and_then(|s| s.trim().parse().ok());
    let now = SystemSource::new(None).read().map(|r| r.limit);
    [v1, now].into_iter().flatten().min()
}

/// How many threads this process may have, with those of the others in its
/// cgroup, where there is a limit.
#[cfg(feature = "hosting")]
pub(crate) fn most_threads() -> Option<u64> {
    let root = Path::new("/sys/fs/cgroup");
    let own = cgroup_dir(Path::new("/proc/self/cgroup"), root).ok()??;
    own.ancestors()
        .take_while(|d| d.starts_with(root))
        .filter_map(|d| std::fs::read_to_string(d.join("pids.max")).ok())
        .filter_map(|max| parse_max(&max).flatten())
        .min()
}

/// The cgroup v2 directory of this process (`0::<path>` in
/// `/proc/self/cgroup`), if it has the memory controller's files. An error
/// when that file is there and cannot be read now (one that may never be
/// read, by a security profile, is as good as none).
fn cgroup_dir(proc_cgroup: &Path, root: &Path) -> std::io::Result<Option<PathBuf>> {
    let text = match std::fs::read_to_string(proc_cgroup) {
        Ok(t) => t,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let Some(rel) = text.lines().find_map(|l| l.strip_prefix("0::")) else {
        return Ok(None);
    };
    // Inside a cgroup namespace the path may be relative to an ancestor
    // the process cannot see; the namespace root is then its own.
    let candidates = [
        root.join(rel.trim().trim_start_matches('/')),
        root.to_path_buf(),
    ];
    Ok(candidates.into_iter().find(|d| {
        !d.components().any(|c| c == std::path::Component::ParentDir)
            && d.join("memory.current").is_file()
            && d.join("memory.max").is_file()
    }))
}

/// `memory.max` of the directories from above `dir` up to `root`, `root`
/// included, where there is one (the real root has none).
fn above(dir: &Path, root: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .skip(1)
        .take_while(|d| d.starts_with(root))
        .map(|d| d.join("memory.max"))
        .filter(|f| f.is_file())
        .collect()
}

/// `memory.max`: a number, or `max` for no limit. `None` when unreadable.
fn parse_max(s: &str) -> Option<Option<u64>> {
    match s.trim() {
        "max" => Some(None),
        n => n.parse().ok().map(Some),
    }
}

fn stat_field(stat: &str, name: &str) -> Option<u64> {
    stat.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == name).then(|| v.trim().parse().ok())?
    })
}

/// The host's memory, in bytes, from the kernel itself: `/proc/meminfo` is
/// hidden from a service with systemd's `ProcSubset=pid` (our unit has it).
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "hosting"))]
fn host_memory() -> Option<u64> {
    let info = rustix::system::sysinfo();
    info.totalram.checked_mul(info.mem_unit.into())
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64", feature = "hosting")))]
fn host_memory() -> Option<u64> {
    None
}

/// `VmRSS` of `/proc/self/status`, in bytes.
fn rss(status: &str) -> Option<u64> {
    kib_field(status, "VmRSS:")
}

/// `MemTotal` of `/proc/meminfo`, in bytes.
fn mem_total(meminfo: &str) -> Option<u64> {
    kib_field(meminfo, "MemTotal:")
}

fn kib_field(text: &str, name: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with(name))?;
    let kib: u64 = line[name.len()..].split_whitespace().next()?.parse().ok()?;
    kib.checked_mul(1024)
}

/// Failed readings in a row before shedding is given up. Overload is
/// when reading `/proc` or the cgroup files can fail (out of file
/// descriptors under a connection flood): one failure keeps the last
/// state, so shedding does not stop exactly when it is needed.
pub const FAILURES_BEFORE_CLEAR: u32 = 3;

/// The sampler's state between readings.
#[derive(Debug, Default)]
pub(crate) struct Sampler {
    failures: u32,
}

/// What one reading did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Unchanged,
    /// Shedding turned on or off by a reading.
    Changed(Reading),
    /// Readings failed `FAILURES_BEFORE_CLEAR` times in a row: shedding
    /// was given up (it was on).
    GaveUp,
    /// Readings failed that often while shedding was off.
    Unreadable,
}

impl Sampler {
    pub(crate) fn step(
        &mut self,
        reading: Option<Reading>,
        pressure: &Pressure,
        high_percent: u8,
        low_percent: u8,
    ) -> Step {
        match reading {
            Some(r) => {
                self.failures = 0;
                if pressure.observe(r, high_percent, low_percent) {
                    Step::Changed(r)
                } else {
                    Step::Unchanged
                }
            }
            None => {
                self.failures = self.failures.saturating_add(1);
                if self.failures != FAILURES_BEFORE_CLEAR {
                    Step::Unchanged
                } else if pressure.shedding() {
                    pressure.clear();
                    Step::GaveUp
                } else {
                    Step::Unreadable
                }
            }
        }
    }
}

/// Samples `source` every `interval` until the task is aborted, applying
/// readings to `pressure` and reporting changes. A failed reading keeps
/// the last state; after `FAILURES_BEFORE_CLEAR` in a row (or nothing to
/// read at all: not Linux, no /proc) it is logged once and shedding is
/// off until a reading succeeds again.
pub(crate) async fn sample(
    mut source: Box<dyn Source>,
    settings: ployrix_gateway_config::MemoryShedding,
    pressure: Arc<Pressure>,
    metrics: Arc<crate::metrics::Metrics>,
    on_change: impl Fn(bool) + Send + 'static,
) {
    let interval = Duration::from_millis(settings.interval_ms);
    let mut sampler = Sampler::default();
    let mut told = None;
    loop {
        let reading = source.read();
        if let Some(r) = reading {
            metrics.memory(r.used, r.limit);
            // Which limit was found is the one thing to check by eye: in
            // some containers it is the host's.
            if told != Some((r.limit, r.source)) {
                told = Some((r.limit, r.source));
                tracing::info!(limit = r.limit, source = r.source, "memory shedding: limit");
            }
        }
        match sampler.step(
            reading,
            &pressure,
            settings.high_percent,
            settings.low_percent,
        ) {
            Step::Unchanged => {}
            Step::Changed(r) => {
                let on = pressure.shedding();
                metrics.memory_shedding(on);
                on_change(on);
                if on {
                    tracing::warn!(
                        used = r.used,
                        limit = r.limit,
                        source = r.source,
                        "memory high: refusing new requests and cache admission"
                    );
                } else {
                    tracing::warn!(
                        used = r.used,
                        limit = r.limit,
                        source = r.source,
                        "memory back under the low watermark: serving again"
                    );
                }
            }
            step @ (Step::GaveUp | Step::Unreadable) => {
                tracing::warn!(
                    "memory shedding is on but memory use cannot be read here (needs Linux /proc or cgroup v2); not shedding"
                );
                if step == Step::GaveUp {
                    metrics.memory_shedding(false);
                    on_change(false);
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn hysteresis_needs_the_high_mark_to_start_and_the_low_mark_to_stop() {
        let p = Pressure::default();
        let r = |used| Reading {
            used,
            limit: 100 * MIB,
            source: "cgroup",
        };
        assert!(!p.observe(r(85 * MIB), 90, 80));
        assert!(!p.shedding());
        assert!(p.observe(r(90 * MIB), 90, 80), "on at the high mark");
        assert!(p.shedding());
        // Between the marks: stays on, no flapping.
        for used in [89, 85, 81, 88, 81] {
            assert!(!p.observe(r(used * MIB), 90, 80));
            assert!(p.shedding(), "{used}");
        }
        assert!(p.observe(r(80 * MIB), 90, 80), "off at the low mark");
        assert!(!p.shedding());
        for used in [81, 85, 89] {
            assert!(!p.observe(r(used * MIB), 90, 80));
            assert!(!p.shedding(), "{used}");
        }
        assert_eq!(p.usage(), (89 * MIB, 100 * MIB));
    }

    #[test]
    fn failed_readings_keep_shedding_until_several_in_a_row() {
        let p = Pressure::default();
        let mut s = Sampler::default();
        let high = Reading {
            used: 95,
            limit: 100,
            source: "cgroup",
        };
        assert_eq!(s.step(Some(high), &p, 90, 80), Step::Changed(high));
        for _ in 1..FAILURES_BEFORE_CLEAR {
            assert_eq!(s.step(None, &p, 90, 80), Step::Unchanged);
            assert!(p.shedding(), "one failed reading does not stop shedding");
        }
        // A success in between starts the count again.
        assert_eq!(s.step(Some(high), &p, 90, 80), Step::Unchanged);
        for _ in 1..FAILURES_BEFORE_CLEAR {
            assert_eq!(s.step(None, &p, 90, 80), Step::Unchanged);
        }
        assert!(p.shedding());
        assert_eq!(s.step(None, &p, 90, 80), Step::GaveUp);
        assert!(!p.shedding());
        // Further failures are not reported again.
        assert_eq!(s.step(None, &p, 90, 80), Step::Unchanged);

        let mut fresh = Sampler::default();
        let q = Pressure::default();
        for _ in 1..FAILURES_BEFORE_CLEAR {
            assert_eq!(fresh.step(None, &q, 90, 80), Step::Unchanged);
        }
        assert_eq!(fresh.step(None, &q, 90, 80), Step::Unreadable);
    }

    #[test]
    fn a_zero_limit_or_huge_values_never_panic_and_never_shed_wrongly() {
        assert!(!next_state(false, u64::MAX, 0, 90, 80));
        assert!(next_state(false, u64::MAX, 1, 90, 80));
        assert!(!next_state(true, 0, u64::MAX, 90, 80));
    }

    /// What the kernel says is what `/proc/meminfo` says.
    #[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "hosting"))]
    #[test]
    fn the_hosts_memory_is_known_without_proc() {
        let meminfo = std::fs::read_to_string("/proc/meminfo").expect("meminfo");
        let (a, b) = (
            mem_total(&meminfo).expect("total"),
            host_memory().expect("total"),
        );
        assert!(a.abs_diff(b) < 1 << 20, "{a} and {b}");
    }

    #[test]
    fn parses_proc_and_cgroup_files() {
        assert_eq!(
            rss("Name:\tx\nVmRSS:\t   2048 kB\nVmSwap: 0 kB\n"),
            Some(2048 * 1024)
        );
        assert_eq!(mem_total("MemTotal:       16384 kB\n"), Some(16384 * 1024));
        assert_eq!(rss("VmRSS: lots kB\n"), None);
        assert_eq!(rss(""), None);
        assert_eq!(parse_max("max\n"), Some(None));
        assert_eq!(parse_max("67108864\n"), Some(Some(64 * MIB)));
        assert_eq!(parse_max("junk"), None);
        assert_eq!(
            stat_field(
                "anon 10\ninactive_file 4096\nactive_file 1\n",
                "inactive_file"
            ),
            Some(4096)
        );
        assert_eq!(stat_field("inactive_file_x 3\n", "inactive_file"), None);
    }

    #[test]
    fn cgroup_reading_subtracts_the_inactive_file_cache() {
        let dir = std::env::temp_dir().join(format!("ployrix-memtest-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).expect("dir");
        std::fs::write(dir.join("sub/memory.current"), "1000000\n").expect("w");
        std::fs::write(dir.join("sub/memory.max"), "2000000\n").expect("w");
        std::fs::write(dir.join("sub/memory.stat"), "inactive_file 250000\n").expect("w");
        std::fs::write(dir.join("cgroup"), "0::/sub\n").expect("w");
        let find = || cgroup_dir(&dir.join("cgroup"), &dir);
        let found = find().expect("readable").expect("found");
        assert_eq!(found, dir.join("sub"));
        let mut c = Cgroup::at(&found, &dir);
        assert_eq!(c.read().expect("read"), Some((750_000, Some(2_000_000))));
        std::fs::write(dir.join("sub/memory.max"), "max\n").expect("w");
        assert_eq!(c.read().expect("read"), Some((750_000, None)));
        // A cgroup file that names a path outside the root is not followed.
        std::fs::write(dir.join("cgroup"), "0::/../../etc\n").expect("w");
        assert_eq!(find().expect("readable"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The limits of the cgroups above count too, and one that cannot be
    /// read is no "unlimited": the reading fails, so shedding stays.
    #[test]
    fn the_smallest_limit_up_to_the_root_counts() {
        let dir = std::env::temp_dir().join(format!("ployrix-memabove-{}", std::process::id()));
        let unit = dir.join("a.slice/b.service");
        std::fs::create_dir_all(&unit).expect("dir");
        for (f, v) in [
            ("cgroup", "0::/a.slice/b.service\n"),
            ("a.slice/memory.max", "3000000\n"),
            ("a.slice/b.service/memory.max", "max\n"),
            ("a.slice/b.service/memory.current", "1000000\n"),
            ("a.slice/b.service/memory.stat", "inactive_file 0\n"),
        ] {
            std::fs::write(dir.join(f), v).expect("w");
        }
        // The root has no limit of its own here, as the real one.
        assert_eq!(above(&unit, &dir), [dir.join("a.slice/memory.max")]);
        let source = |limit| SystemSource::at(dir.join("cgroup"), dir.clone(), limit);
        let read = |s: &mut SystemSource| s.read().map(|r| (r.used, r.limit, r.source));
        let mut s = source(None);
        assert_eq!(read(&mut s), Some((1_000_000, 3_000_000, "cgroup")));
        std::fs::write(unit.join("memory.max"), "2500000\n").expect("w");
        assert_eq!(read(&mut s), Some((1_000_000, 2_500_000, "cgroup")));
        assert_eq!(
            read(&mut source(Some(7))),
            Some((1_000_000, 7, "configured"))
        );
        // Files that cannot be read (here: folders of that name).
        for f in [
            "cgroup",
            "a.slice/memory.max",
            "a.slice/b.service/memory.stat",
        ] {
            let mut s = source(None);
            if f != "cgroup" {
                // Found while the file was still one.
                s.cgroup = Some(Some(Cgroup::at(&unit, &dir)));
            }
            let was = std::fs::read(dir.join(f)).expect("r");
            std::fs::remove_file(dir.join(f)).expect("rm");
            std::fs::create_dir(dir.join(f)).expect("mkdir");
            assert_eq!(read(&mut s), None, "{f}");
            std::fs::remove_dir(dir.join(f)).expect("rmdir");
            std::fs::write(dir.join(f), was).expect("w");
            assert!(read(&mut s).is_some(), "{f}");
        }
        // Moved to another cgroup, the old one gone: found again.
        let mut s = source(None);
        s.cgroup = Some(Some(Cgroup::at(&dir.join("gone"), &dir)));
        assert_eq!(read(&mut s), None);
        assert_eq!(read(&mut s), Some((1_000_000, 2_500_000, "cgroup")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once open, the files are read without opening them again.
    #[test]
    fn a_reading_needs_no_new_file_descriptor() {
        let dir = std::env::temp_dir().join(format!("ployrix-memkept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("memory.current");
        std::fs::write(&path, "123\n").expect("w");
        let mut kept = Kept::new(&path);
        assert_eq!(kept.read().expect("first"), "123\n");
        std::fs::write(&path, "4567\n").expect("w");
        assert_eq!(kept.read().expect("changed"), "4567\n");
        // Not by its name: that is gone.
        std::fs::remove_file(&path).expect("rm");
        assert_eq!(kept.read().expect("kept"), "4567\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct Script(std::sync::Mutex<Vec<u64>>);

    impl Source for Script {
        fn read(&mut self) -> Option<Reading> {
            let mut v = self.0.lock().ok()?;
            (!v.is_empty()).then(|| Reading {
                used: v.remove(0),
                limit: 100,
                source: "cgroup",
            })
        }
    }

    #[tokio::test]
    async fn the_sampler_sheds_and_recovers_from_injected_readings() {
        let pressure = Arc::new(Pressure::default());
        let metrics = Arc::new(crate::metrics::Metrics::new());
        let changes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = changes.clone();
        let settings = ployrix_gateway_config::MemoryShedding {
            interval_ms: 100,
            ..Default::default()
        };
        let task = tokio::spawn(sample(
            Box::new(Script(std::sync::Mutex::new(vec![50, 95, 85, 82, 79, 85]))),
            settings,
            pressure.clone(),
            metrics.clone(),
            move |on| seen.lock().expect("lock").push(on),
        ));
        tokio::time::sleep(Duration::from_millis(750)).await;
        task.abort();
        assert_eq!(*changes.lock().expect("lock"), vec![true, false]);
        assert!(!pressure.shedding());
        let text = metrics.encode();
        assert!(text.contains("gateway_memory_shedding 0"), "{text}");
        assert!(text.contains("gateway_memory_limit_bytes 100"), "{text}");
    }
}
