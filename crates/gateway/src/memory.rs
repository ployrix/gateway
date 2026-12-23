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
pub trait Source: Send + Sync + 'static {
    fn read(&self) -> Option<Reading>;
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

/// Readings from Linux: the cgroup v2 the process is in, else the resident
/// set. `limit` replaces the detected limit when set.
#[derive(Debug)]
pub struct SystemSource {
    cgroup: Option<PathBuf>,
    /// The cgroups above it that can be seen: their limits hold for this
    /// process too (`MemoryMax=` on a systemd slice).
    above: Vec<PathBuf>,
    limit: Option<u64>,
}

impl SystemSource {
    pub fn new(limit: Option<u64>) -> Self {
        let root = Path::new("/sys/fs/cgroup");
        let cgroup = cgroup_dir(Path::new("/proc/self/cgroup"), root);
        Self {
            above: cgroup.as_deref().map_or_else(Vec::new, |d| above(d, root)),
            cgroup,
            limit,
        }
    }
}

impl Source for SystemSource {
    fn read(&self) -> Option<Reading> {
        if let Some(dir) = &self.cgroup
            && let Some((used, max)) = cgroup_reading(dir)
        {
            // This process's own use, also against a limit it shares: what
            // its neighbours use is not for it to refuse requests over.
            let max = self
                .above
                .iter()
                .filter_map(|d| cgroup_max(d).flatten())
                .chain(max)
                .min();
            match (self.limit, max) {
                (Some(l), _) => {
                    return Some(Reading {
                        used,
                        limit: l,
                        source: "configured",
                    });
                }
                (None, Some(max)) => {
                    return Some(Reading {
                        used,
                        limit: max,
                        source: "cgroup",
                    });
                }
                // An unlimited cgroup: measure the process against the host.
                (None, None) => {}
            }
        }
        let used = rss(&std::fs::read_to_string("/proc/self/status").ok()?)?;
        let (limit, source) = match self.limit {
            Some(l) => (l, "configured"),
            None => (
                std::fs::read_to_string("/proc/meminfo")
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

/// The cgroup v2 directory of this process (`0::<path>` in
/// `/proc/self/cgroup`), if it has the memory controller's files.
fn cgroup_dir(proc_cgroup: &Path, root: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(proc_cgroup).ok()?;
    let rel = text.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    // Inside a cgroup namespace the path may be relative to an ancestor
    // the process cannot see; the namespace root is then its own.
    let candidates = [root.join(rel.trim_start_matches('/')), root.to_path_buf()];
    candidates.into_iter().find(|d| {
        !d.components().any(|c| c == std::path::Component::ParentDir)
            && d.join("memory.current").is_file()
    })
}

/// The directories from above `dir` up to `root`, `root` included.
fn above(dir: &Path, root: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .skip(1)
        .take_while(|d| d.starts_with(root))
        .map(Path::to_path_buf)
        .collect()
}

/// `memory.max` of a cgroup v2 directory (the real root has none).
fn cgroup_max(dir: &Path) -> Option<Option<u64>> {
    parse_max(&std::fs::read_to_string(dir.join("memory.max")).ok()?)
}

/// Working set and limit (`None`: `max`) of a cgroup v2 directory.
fn cgroup_reading(dir: &Path) -> Option<(u64, Option<u64>)> {
    let current: u64 = std::fs::read_to_string(dir.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let inactive = std::fs::read_to_string(dir.join("memory.stat"))
        .ok()
        .and_then(|s| stat_field(&s, "inactive_file"))
        .unwrap_or(0);
    let max = cgroup_max(dir)?;
    Some((current.saturating_sub(inactive), max))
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
    source: Box<dyn Source>,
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
        let found = cgroup_dir(&dir.join("cgroup"), &dir).expect("found");
        assert_eq!(found, dir.join("sub"));
        assert_eq!(cgroup_reading(&found), Some((750_000, Some(2_000_000))));
        std::fs::write(dir.join("sub/memory.max"), "max\n").expect("w");
        assert_eq!(cgroup_reading(&found), Some((750_000, None)));
        // The limits above it count too, up to the root and no further.
        std::fs::create_dir_all(dir.join("a.slice/b.service")).expect("dir");
        let up = above(&dir.join("a.slice/b.service"), &dir);
        assert_eq!(up, [dir.join("a.slice"), dir.clone()]);
        assert!(above(&dir, &dir).is_empty());
        for (f, v) in [
            ("a.slice/memory.max", "3000000\n"),
            ("a.slice/b.service/memory.max", "max\n"),
            ("a.slice/b.service/memory.current", "1000000\n"),
        ] {
            std::fs::write(dir.join(f), v).expect("w");
        }
        let source = |limit| SystemSource {
            cgroup: Some(dir.join("a.slice/b.service")),
            above: up.clone(),
            limit,
        };
        let read = source(None).read().expect("reading");
        assert_eq!(
            (read.used, read.limit, read.source),
            (1_000_000, 3_000_000, "cgroup")
        );
        std::fs::write(dir.join("memory.max"), "2500000\n").expect("w");
        assert_eq!(source(None).read().expect("reading").limit, 2_500_000);
        assert_eq!(source(Some(7)).read().expect("reading").limit, 7);
        // A cgroup file that names a path outside the root is not followed.
        std::fs::write(dir.join("cgroup"), "0::/../../etc\n").expect("w");
        assert_eq!(cgroup_dir(&dir.join("cgroup"), &dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct Script(std::sync::Mutex<Vec<u64>>);

    impl Source for Script {
        fn read(&self) -> Option<Reading> {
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
