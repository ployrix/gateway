//! Facts about the host the gateway runs on, read without changing
//! anything (`/proc`, `/sys/fs/cgroup`, `statvfs`), and the checks on them.
//! Elsewhere than Linux most facts are unknown and reported as such.

use crate::finding::{Finding, Severity};
use ployrix_gateway_config::{GatewayConfig, ListenerProtocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// A limit read from the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reading {
    Value(u64),
    Unlimited,
    #[default]
    Unknown,
}

/// Free space of the file system holding one of the gateway's directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// What the directory is for (`ACME storage`, `disk cache`, `state`).
    pub label: String,
    pub path: PathBuf,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// What Doctor knows about the host. Fields it could not read stay
/// unknown; checks report them as `unknown` instead of guessing.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    /// Whether a `ployrix-gateway` process runs on this host (`None`: not
    /// determinable here).
    pub gateway_running: Option<bool>,
    /// The gateway process's soft limit on open files.
    pub open_files: Reading,
    /// The memory limit of the gateway's cgroup (or this process's when no
    /// gateway process was found).
    pub memory_limit: Reading,
    /// The CPU quota of that cgroup, in thousandths of a CPU.
    pub cpu_limit_millis: Reading,
    pub disks: Vec<Disk>,
    /// TCP sockets listening on this host (`None`: not readable).
    pub listening: Option<Vec<SocketAddr>>,
    pub clock_synced: Option<bool>,
    /// `None`: unknown; `Some(None)`: clients keep their own addresses;
    /// `Some(Some(reason))`: Docker hands the gateway one shared address.
    pub shared_client_address: Option<Option<String>>,
}

/// Bytes read from any one system file at most.
const MAX_FILE: u64 = 256 * 1024;

fn read_small(path: &Path) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).ok()?;
    // Regular files only: a FIFO in its place would block the read.
    // (/proc and /sys files report as regular files of size 0.)
    if !meta.is_file() {
        return None;
    }
    let mut s = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_string(&mut s)
        .ok()?;
    Some(s)
}

/// The soft `Max open files` of a `/proc/<pid>/limits` text.
pub fn parse_open_files(limits: &str) -> Reading {
    for line in limits.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            return match rest.split_whitespace().next() {
                Some("unlimited") => Reading::Unlimited,
                Some(n) => n.parse().map(Reading::Value).unwrap_or(Reading::Unknown),
                None => Reading::Unknown,
            };
        }
    }
    Reading::Unknown
}

/// `memory.max` of cgroup v2: `max` or a number of bytes.
pub fn parse_memory_max(s: &str) -> Reading {
    match s.trim() {
        "max" => Reading::Unlimited,
        n => n.parse().map(Reading::Value).unwrap_or(Reading::Unknown),
    }
}

/// `cpu.max` of cgroup v2: `max 100000` or `<quota> <period>`, in
/// thousandths of a CPU.
pub fn parse_cpu_max(s: &str) -> Reading {
    let mut it = s.split_whitespace();
    match (it.next(), it.next().and_then(|p| p.parse::<u64>().ok())) {
        (Some("max"), _) => Reading::Unlimited,
        (Some(q), Some(period)) if period > 0 => q
            .parse::<u64>()
            .map(|q| Reading::Value(q.saturating_mul(1000) / period))
            .unwrap_or(Reading::Unknown),
        _ => Reading::Unknown,
    }
}

/// Listening sockets of a `/proc/net/tcp` or `/proc/net/tcp6` text.
pub fn parse_proc_net_tcp(text: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1).take(100_000) {
        let mut cols = line.split_whitespace();
        let (Some(_), Some(local), Some(_), Some(state)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if state != "0A" {
            continue;
        }
        let Some((addr, port)) = local.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let ip = match addr.len() {
            8 => u32::from_str_radix(addr, 16)
                .ok()
                .map(|n| IpAddr::V4(Ipv4Addr::from(n.swap_bytes()))),
            32 => {
                // Four 32-bit words, each in host (little-endian) order.
                let mut bytes = [0u8; 16];
                let mut ok = true;
                for w in 0..4 {
                    match u32::from_str_radix(&addr[w * 8..w * 8 + 8], 16) {
                        Ok(n) => {
                            bytes[w * 4..w * 4 + 4].copy_from_slice(&n.swap_bytes().to_be_bytes())
                        }
                        Err(_) => ok = false,
                    }
                }
                ok.then(|| IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        };
        if let Some(ip) = ip {
            out.push(SocketAddr::new(ip, port));
        }
    }
    out
}

/// The cgroup v2 path of a `/proc/<pid>/cgroup` text.
fn cgroup_path(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

fn gateway_pid() -> Option<Option<u32>> {
    let dir = std::fs::read_dir("/proc").ok()?;
    for e in dir.flatten().take(200_000) {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        // `comm` holds the first 15 bytes of the name: exactly
        // `ployrix-gateway`, which no other Ployrix binary shortens to.
        if read_small(&e.path().join("comm")).is_some_and(|c| c.trim_end() == "ployrix-gateway") {
            return Some(Some(pid));
        }
    }
    Some(None)
}

fn free_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        // The nearest existing directory: a storage directory the gateway
        // has not created yet lives on its parent's file system.
        let mut p = path;
        loop {
            if p.exists() {
                break;
            }
            p = p.parent()?;
        }
        let s = rustix::fs::statvfs(p).ok()?;
        Some((
            s.f_bavail.saturating_mul(s.f_frsize),
            s.f_blocks.saturating_mul(s.f_frsize),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Whether Docker on this host hands published ports' clients to
/// containers with one shared address (Docker's userland proxy).
fn docker_sharing(gateway_cgroup: Option<&str>) -> Option<Option<String>> {
    let in_container = gateway_cgroup.map(|c| c.contains("docker") || c.contains("containerd"));
    if in_container == Some(false) {
        return Some(None);
    }
    let daemon = read_small(Path::new("/etc/docker/daemon.json"))
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    if daemon.as_ref().is_some_and(|d| d["iptables"] == false) {
        return Some(Some(
            "Docker runs with iptables off (/etc/docker/daemon.json)".into(),
        ));
    }
    let rootless = std::fs::read_dir("/run/user")
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .take(1_000)
        .any(|e| e.path().join("docker.sock").exists());
    if rootless {
        return Some(Some(
            "rootless Docker (a docker.sock under /run/user)".into(),
        ));
    }
    let docker = Path::new("/var/run/docker.sock").exists();
    match (in_container, docker) {
        (_, false) | (Some(false), _) => Some(None),
        // Rootful with iptables on: published ports keep client addresses
        // over IPv4 (IPv6 through the userland proxy is not detected).
        (Some(true), true) => Some(None),
        (None, true) => None,
    }
}

impl HostFacts {
    /// Reads what this host offers. `dirs` are the gateway's directories
    /// to check for free space, with a label each.
    pub fn collect(dirs: &[(String, PathBuf)]) -> Self {
        let mut f = Self {
            disks: dirs
                .iter()
                .filter_map(|(label, path)| {
                    free_space(path).map(|(free, total)| Disk {
                        label: label.clone(),
                        path: path.clone(),
                        free_bytes: free,
                        total_bytes: total,
                    })
                })
                .collect(),
            ..Self::default()
        };
        if !cfg!(target_os = "linux") {
            return f;
        }
        let pid = gateway_pid();
        f.gateway_running = pid.map(|p| p.is_some());
        let proc_dir = match pid.flatten() {
            Some(p) => PathBuf::from(format!("/proc/{p}")),
            None => PathBuf::from("/proc/self"),
        };
        if pid.flatten().is_some() {
            f.open_files = read_small(&proc_dir.join("limits"))
                .map(|s| parse_open_files(&s))
                .unwrap_or_default();
        }
        let cg = read_small(&proc_dir.join("cgroup")).and_then(|s| cgroup_path(&s));
        if let Some(cg) = &cg {
            let base = Path::new("/sys/fs/cgroup").join(cg.trim_start_matches('/'));
            f.memory_limit = read_small(&base.join("memory.max"))
                .map(|s| parse_memory_max(&s))
                .unwrap_or_default();
            f.cpu_limit_millis = read_small(&base.join("cpu.max"))
                .map(|s| parse_cpu_max(&s))
                .unwrap_or_default();
        }
        let mut listening = Vec::new();
        let mut read_any = false;
        for p in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Some(s) = read_small(Path::new(p)) {
                read_any = true;
                listening.extend(parse_proc_net_tcp(&s));
            }
        }
        f.listening = read_any.then_some(listening);
        f.clock_synced = if Path::new("/run/systemd/timesync/synchronized").exists() {
            Some(true)
        } else if Path::new("/run/systemd/timesync").is_dir() && !Path::new("/run/chrony").exists()
        {
            Some(false)
        } else {
            None
        };
        f.shared_client_address = docker_sharing(if pid.flatten().is_some() {
            cg.as_deref()
        } else {
            None
        });
        f
    }
}

/// Connections the document allows at once across its listeners.
pub fn connection_budget(cfg: &GatewayConfig) -> u64 {
    let total = u64::from(cfg.limits.effective_max_connections());
    let listeners = cfg
        .listeners
        .iter()
        .filter(|l| {
            matches!(
                l.protocol,
                ListenerProtocol::Http | ListenerProtocol::Https | ListenerProtocol::Tcp
            )
        })
        .count() as u64;
    let per_listener = listeners * u64::from(cfg.limits.max_connections_per_listener);
    if total > 0 {
        total.min(per_listener.max(1))
    } else {
        per_listener
    }
}

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Every host check. `cfg` is the document the gateway serves (or will).
pub fn check(cfg: Option<&GatewayConfig>, facts: &HostFacts) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(cfg) = cfg {
        out.push(open_files(cfg, facts));
        out.push(memory(cfg, facts));
        out.extend(ports(cfg, facts));
    }
    out.extend(disks(cfg, facts));
    out.push(cpu(facts));
    out.push(clock(facts));
    out
}

fn open_files(cfg: &GatewayConfig, facts: &HostFacts) -> Finding {
    let conns = connection_budget(cfg);
    // Each proxied connection holds the client socket and, while a request
    // is in flight, one upstream socket; 256 for files, listeners, logs.
    let needed = conns.saturating_mul(2).saturating_add(256);
    let subject = "gateway process";
    match facts.open_files {
        Reading::Unknown => Finding::new("RES-001", Severity::Unknown, subject, "open-files limit not readable")
            .evidence(if facts.gateway_running == Some(false) {
                "no ployrix-gateway process on this host"
            } else {
                "not readable here (/proc/<pid>/limits, Linux only)"
            })
            .expected(format!("at least {needed} open files for {conns} connections")),
        Reading::Unlimited => Finding::new("RES-001", Severity::Passed, subject, "no open-files limit"),
        Reading::Value(limit) if limit >= needed => Finding::new(
            "RES-001",
            Severity::Passed,
            subject,
            format!("open-files limit {limit} covers {conns} connections"),
        ),
        Reading::Value(limit) => Finding::new(
            "RES-001",
            if limit < conns { Severity::Critical } else { Severity::Warning },
            subject,
            "the open-files limit is below what the connection limit needs",
        )
        .evidence(format!("soft limit {limit}; the document allows {conns} connections (about {needed} files with upstream sockets)"))
        .expected(format!("a soft limit of at least {needed}"))
        .explain("When the process runs out of file descriptors it can neither accept clients nor open upstream connections; requests fail long before the connection limit protects anything.")
        .fix("Raise LimitNOFILE in the systemd unit (or --ulimit nofile in Docker), or lower limits.max_connections / max_connections_per_listener."),
    }
}

fn memory(cfg: &GatewayConfig, facts: &HostFacts) -> Finding {
    let subject = "gateway process";
    let Some(cache) = &cfg.cache else {
        return Finding::new(
            "RES-002",
            Severity::Passed,
            subject,
            "no response cache in memory",
        );
    };
    match facts.memory_limit {
        Reading::Unknown => Finding::new("RES-002", Severity::Unknown, subject, "memory limit not readable")
            .evidence("not readable here (cgroup v2 memory.max, Linux only)"),
        Reading::Unlimited => Finding::new("RES-002", Severity::Passed, subject, "no memory limit on the gateway's cgroup"),
        Reading::Value(limit) if cache.memory_bytes.saturating_mul(2) <= limit => Finding::new(
            "RES-002",
            Severity::Passed,
            subject,
            format!("cache {} MiB within a {} MiB limit", cache.memory_bytes / MIB, limit / MIB),
        ),
        Reading::Value(limit) => Finding::new(
            "RES-002",
            if cache.memory_bytes >= limit { Severity::Critical } else { Severity::Warning },
            "cache.memory_bytes",
            "the response cache may take most of the memory limit",
        )
        .evidence(format!("cache.memory_bytes {} MiB; memory limit {} MiB", cache.memory_bytes / MIB, limit / MIB))
        .expected("the cache at most half the memory limit, so connections and buffers fit beside it")
        .explain("A full cache plus the connections' buffers pushes the process to its limit; the kernel then kills it (OOM) and every connection drops.")
        .fix("Lower cache.memory_bytes, raise the container's memory limit, or turn on limits.memory_shedding (the adaptive profile) so cache admission pauses near the limit."),
    }
}

fn disks(cfg: Option<&GatewayConfig>, facts: &HostFacts) -> Vec<Finding> {
    let cache_max = cfg
        .and_then(|c| c.cache.as_ref())
        .and_then(|c| c.disk.as_ref())
        .map(|d| (d.path.clone(), d.max_bytes));
    facts
        .disks
        .iter()
        .map(|d| {
            let subject = format!("{} ({})", d.label, d.path.display());
            let pct = d
                .free_bytes
                .saturating_mul(100)
                .checked_div(d.total_bytes)
                .unwrap_or(100);
            let evidence = format!(
                "{} MiB free of {} MiB ({pct} %)",
                d.free_bytes / MIB,
                d.total_bytes / MIB
            );
            let low = |sev: Severity| {
                Finding::new("RES-003", sev, &subject, "little free disk space")
                    .evidence(&evidence)
                    .expected("at least 5 % and 1 GiB free")
                    .explain("Certificates, the last-known-good document, the access log and the disk cache are written here; a full disk makes renewals and saves fail.")
                    .fix("Free space or move the directory to a larger file system.")
            };
            if d.free_bytes < 100 * MIB || pct < 1 {
                low(Severity::Critical)
            } else if d.free_bytes < GIB || pct < 5 {
                low(Severity::Warning)
            } else if let Some((_, max)) = cache_max
                .as_ref()
                .filter(|(p, _)| p == &d.path)
                .filter(|(_, max)| *max > d.free_bytes)
            {
                Finding::new("RES-003", Severity::Warning, &subject, "the disk cache may outgrow the free space")
                    .evidence(format!("cache.disk.max_bytes {} MiB; {evidence}", max / MIB))
                    .expected("cache.disk.max_bytes below the free space")
                    .explain("The cache fills the file system before it reaches its own limit.")
                    .fix("Lower cache.disk.max_bytes or give the cache a larger file system.")
            } else {
                Finding::new("RES-003", Severity::Passed, &subject, evidence.clone())
            }
        })
        .collect()
}

fn cpu(facts: &HostFacts) -> Finding {
    let subject = "gateway process";
    match facts.cpu_limit_millis {
        Reading::Unknown => Finding::new("RES-004", Severity::Unknown, subject, "CPU quota not readable")
            .evidence("not readable here (cgroup v2 cpu.max, Linux only)"),
        Reading::Unlimited => Finding::new("RES-004", Severity::Passed, subject, "no CPU quota"),
        Reading::Value(m) if m >= 1000 => Finding::new("RES-004", Severity::Passed, subject, format!("CPU quota {:.1} CPUs", m as f64 / 1000.0)),
        Reading::Value(m) => Finding::new("RES-004", Severity::Recommendation, subject, "less than one CPU")
            .evidence(format!("cpu.max allows {:.2} CPUs", m as f64 / 1000.0))
            .expected("at least one CPU for a gateway serving production traffic")
            .explain("TLS handshakes and compression are CPU-bound; under a fraction of a CPU latency rises with every burst while the quota throttles the process.")
            .fix("Raise the container's CPU limit (--cpus) or the unit's CPUQuota."),
    }
}

fn ports(cfg: &GatewayConfig, facts: &HostFacts) -> Vec<Finding> {
    let Some(listening) = &facts.listening else {
        return vec![
            Finding::new(
                "HOST-001",
                Severity::Unknown,
                "listeners",
                "listening sockets not readable",
            )
            .evidence("not readable here (/proc/net/tcp, Linux only)"),
        ];
    };
    if facts.gateway_running == Some(true) {
        return vec![Finding::new(
            "HOST-001",
            Severity::Passed,
            "listeners",
            "the gateway is running and holds its ports",
        )];
    }
    let taken: Vec<String> = cfg
        .listeners
        .iter()
        .filter(|l| {
            listening.iter().any(|s| {
                s.port() == l.address.port()
                    && (s.ip() == l.address.ip()
                        || s.ip().is_unspecified()
                        || l.address.ip().is_unspecified())
            })
        })
        .map(|l| format!("{} ({})", l.name, l.address))
        .collect();
    if taken.is_empty() {
        return vec![Finding::new(
            "HOST-001",
            Severity::Passed,
            "listeners",
            "listener ports are free",
        )];
    }
    let taken: Vec<&str> = taken.iter().map(String::as_str).collect();
    vec![Finding::new("HOST-001", Severity::Warning, "listeners", "listener ports are taken by another program")
        .evidence(format!("listening already: {}", crate::config::list(&taken)))
        .expected("the listeners' ports free when the gateway is not running")
        .explain("The gateway cannot bind these listeners and starts without them (or refuses the document).")
        .fix("Stop the program holding the port (`ss -ltnp` names it) or move the listener.")]
}

fn clock(facts: &HostFacts) -> Finding {
    match facts.clock_synced {
        Some(true) => Finding::new("HOST-002", Severity::Passed, "system clock", "synchronised (systemd-timesyncd)"),
        Some(false) => Finding::new("HOST-002", Severity::Warning, "system clock", "the clock is not synchronised")
            .evidence("systemd-timesyncd has not synchronised the clock")
            .expected("a synchronised clock (NTP)")
            .explain("Certificate validity, ACME orders and expiry warnings all depend on the clock; a drifting clock refuses valid certificates or serves expired ones.")
            .fix("Check `timedatectl status` and the NTP servers the host can reach."),
        None => Finding::new("HOST-002", Severity::Unknown, "system clock", "synchronisation not determinable")
            .evidence("no systemd-timesyncd state here (chrony and others are not read)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(v: serde_json::Value) -> GatewayConfig {
        GatewayConfig::from_json(v.to_string().as_bytes()).expect("valid")
    }

    fn base() -> serde_json::Value {
        json!({"version": 1,
               "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
               "limits": {"max_connections_per_listener": 1000}})
    }

    fn sev(out: &[Finding], id: &str) -> Severity {
        out.iter()
            .find(|f| f.id == id)
            .map(|f| f.severity)
            .expect(id)
    }

    #[test]
    fn system_files_are_parsed() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 524288               files\n";
        assert_eq!(parse_open_files(limits), Reading::Value(1024));
        assert_eq!(
            parse_open_files("Max open files unlimited unlimited files"),
            Reading::Unlimited
        );
        assert_eq!(parse_memory_max("max\n"), Reading::Unlimited);
        assert_eq!(parse_memory_max("67108864\n"), Reading::Value(67_108_864));
        assert_eq!(parse_cpu_max("50000 100000\n"), Reading::Value(500));
        assert_eq!(parse_cpu_max("max 100000"), Reading::Unlimited);
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 0\n   1: 0100007F:1F90 00000000:0000 01 0\n";
        assert_eq!(
            parse_proc_net_tcp(tcp),
            vec!["0.0.0.0:80".parse().expect("addr")]
        );
        let tcp6 = "  sl  local_address\n   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A\n";
        assert_eq!(
            parse_proc_net_tcp(tcp6),
            vec!["[::1]:443".parse().expect("addr")]
        );
        assert_eq!(
            cgroup_path("0::/system.slice/x.service\n").as_deref(),
            Some("/system.slice/x.service")
        );
    }

    #[test]
    fn res_001_open_files_below_the_connection_limit() {
        let c = cfg(base());
        let low = HostFacts {
            open_files: Reading::Value(1024),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &low), "RES-001"), Severity::Warning);
        let tiny = HostFacts {
            open_files: Reading::Value(512),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &tiny), "RES-001"), Severity::Critical);
        let ok = HostFacts {
            open_files: Reading::Value(65_536),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &ok), "RES-001"), Severity::Passed);
        assert_eq!(
            sev(&check(Some(&c), &HostFacts::default()), "RES-001"),
            Severity::Unknown
        );
    }

    #[test]
    fn res_002_cache_against_the_memory_limit() {
        let mut v = base();
        v["cache"] = json!({"memory_bytes": 64 * MIB});
        let c = cfg(v);
        let small = HostFacts {
            memory_limit: Reading::Value(96 * MIB),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &small), "RES-002"), Severity::Warning);
        let big = HostFacts {
            memory_limit: Reading::Value(512 * MIB),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &big), "RES-002"), Severity::Passed);
        assert_eq!(
            sev(&check(Some(&cfg(base())), &small), "RES-002"),
            Severity::Passed,
            "no cache"
        );
    }

    #[test]
    fn res_003_free_disk_space() {
        let disk = |free, total| HostFacts {
            disks: vec![Disk {
                label: "state".into(),
                path: "/var/lib/x".into(),
                free_bytes: free,
                total_bytes: total,
            }],
            ..HostFacts::default()
        };
        assert_eq!(
            sev(&check(None, &disk(50 * MIB, 100 * GIB)), "RES-003"),
            Severity::Critical
        );
        assert_eq!(
            sev(&check(None, &disk(2 * GIB, 100 * GIB)), "RES-003"),
            Severity::Warning
        );
        assert_eq!(
            sev(&check(None, &disk(50 * GIB, 100 * GIB)), "RES-003"),
            Severity::Passed
        );
        let mut v = base();
        v["cache"] = json!({"disk": {"path": "/var/lib/x", "max_bytes": 80 * GIB}});
        assert_eq!(
            sev(&check(Some(&cfg(v)), &disk(50 * GIB, 100 * GIB)), "RES-003"),
            Severity::Warning
        );
    }

    #[test]
    fn res_004_cpu_quota() {
        let low = HostFacts {
            cpu_limit_millis: Reading::Value(500),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(None, &low), "RES-004"), Severity::Recommendation);
        let ok = HostFacts {
            cpu_limit_millis: Reading::Value(2000),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(None, &ok), "RES-004"), Severity::Passed);
    }

    #[test]
    fn host_001_ports_taken_while_the_gateway_is_stopped() {
        let c = cfg(base());
        let taken = HostFacts {
            gateway_running: Some(false),
            listening: Some(vec!["0.0.0.0:80".parse().expect("addr")]),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &taken), "HOST-001"), Severity::Warning);
        let free = HostFacts {
            gateway_running: Some(false),
            listening: Some(vec!["127.0.0.1:5432".parse().expect("addr")]),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(Some(&c), &free), "HOST-001"), Severity::Passed);
        let running = HostFacts {
            gateway_running: Some(true),
            ..taken
        };
        assert_eq!(
            sev(&check(Some(&c), &running), "HOST-001"),
            Severity::Passed
        );
    }

    #[test]
    fn host_002_clock_synchronisation() {
        let off = HostFacts {
            clock_synced: Some(false),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(None, &off), "HOST-002"), Severity::Warning);
        let on = HostFacts {
            clock_synced: Some(true),
            ..HostFacts::default()
        };
        assert_eq!(sev(&check(None, &on), "HOST-002"), Severity::Passed);
        assert_eq!(
            sev(&check(None, &HostFacts::default()), "HOST-002"),
            Severity::Unknown
        );
    }

    #[test]
    fn collecting_on_this_host_never_fails() {
        let f = HostFacts::collect(&[("tmp".into(), std::env::temp_dir())]);
        assert_eq!(f.disks.len(), usize::from(cfg!(unix)));
    }
}
