//! The cache's disk tier.
//!
//! Every response the memory tier stores is also written to a file of its
//! own (`<sha256 of key and variant>.c`, through a temporary file and a
//! rename, mode 0600, in a directory of mode 0700). On a memory miss the
//! file is read back, checked against its SHA-256 trailer and promoted.
//! At start the directory is scanned in the background to rebuild the
//! index; damaged, foreign-looking or expired files are removed. The
//! directory is bounded by bytes, least recently used first.
//!
//! The files are the gateway's own: a damaged file is dropped, never
//! served, but the tier does not defend against someone who can write to
//! the directory (they could also replace the binary's configuration).

use super::{Freshness, VaryKey};
use bytes::Bytes;
use http::StatusCode;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use ring::digest::{SHA256, digest};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"PLXGWC01";
/// The leading part of a file read at start; it holds everything but the
/// headers and the body.
const META_PREFIX: usize = 64 * 1024;
const MAX_STR: usize = 64 * 1024;
const MAX_HEADERS: usize = 1_024;
/// Writes queued at once; more are skipped (memory still holds them).
const MAX_PENDING_WRITES: usize = 32;
/// How long past its last use (stale-while-revalidate or stale-if-error
/// included) a file is kept for revalidation.
const KEEP_STALE: Duration = Duration::from_secs(3_600);

/// A response as written to disk.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Record {
    pub key: Arc<str>,
    pub tenant: Arc<str>,
    pub vary: VaryKey,
    pub tags: Box<[Box<str>]>,
    pub stored_unix: u64,
    pub fresh: Freshness,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Record {
    fn expired(&self, now: u64) -> bool {
        expired(self.stored_unix, &self.fresh, now)
    }

    /// How long ago it was stored.
    pub fn age(&self) -> Duration {
        Duration::from_secs(unix_now().saturating_sub(self.stored_unix))
    }
}

fn expired(stored_unix: u64, f: &Freshness, now: u64) -> bool {
    let keep = f.ttl + f.swr.max(f.sie) + KEEP_STALE;
    now.saturating_sub(stored_unix) >= keep.as_secs()
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the index keeps per file.
#[derive(Debug)]
struct Meta {
    key: Arc<str>,
    tenant: Arc<str>,
    vary: VaryKey,
    tags: Box<[Box<str>]>,
    stored_unix: u64,
    fresh: Freshness,
    size: u64,
    tick: u64,
}

/// Memory the index may use: entries are evicted (oldest first) beyond
/// it, whatever the disk budget, so many small entries (one per query
/// string) cannot exhaust memory.
const INDEX_RAM: u64 = 64 << 20;

impl Meta {
    /// Approximate memory of this entry in the index (with its name, LRU
    /// and key-table slots).
    fn ram(&self) -> u64 {
        let vary: usize = self
            .vary
            .iter()
            .map(|(n, v)| n.as_str().len() + v.as_ref().map_or(0, |v| v.len()) + 32)
            .sum();
        let tags: usize = self.tags.iter().map(|t| t.len() + 16).sum();
        (self.key.len() + self.tenant.len() + vary + tags + 256) as u64
    }
}

#[derive(Debug, Default)]
struct Index {
    files: HashMap<Box<str>, Meta>,
    by_key: HashMap<Arc<str>, Vec<Box<str>>>,
    lru: BTreeMap<u64, Box<str>>,
    bytes: u64,
    ram: u64,
    tick: u64,
}

impl Index {
    fn insert(&mut self, name: Box<str>, mut meta: Meta) {
        self.remove(&name);
        self.tick += 1;
        meta.tick = self.tick;
        self.lru.insert(meta.tick, name.clone());
        self.bytes += meta.size;
        self.ram += meta.ram();
        self.by_key
            .entry(meta.key.clone())
            .or_default()
            .push(name.clone());
        self.files.insert(name, meta);
    }

    fn remove(&mut self, name: &str) -> bool {
        let Some(m) = self.files.remove(name) else {
            return false;
        };
        self.lru.remove(&m.tick);
        self.bytes -= m.size;
        self.ram -= m.ram();
        if let Some(v) = self.by_key.get_mut(&m.key) {
            v.retain(|n| &**n != name);
            if v.is_empty() {
                self.by_key.remove(&m.key);
            }
        }
        true
    }

    fn touch(&mut self, name: &str) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(m) = self.files.get_mut(name) {
            self.lru.remove(&m.tick);
            m.tick = tick;
            self.lru.insert(tick, name.into());
        }
    }

    /// Names to delete so the files fit in `max` bytes and the index in
    /// [`INDEX_RAM`].
    fn evict(&mut self, max: u64) -> Vec<Box<str>> {
        let mut gone = Vec::new();
        while self.bytes > max || self.ram > INDEX_RAM {
            let Some((_, name)) = self.lru.pop_first() else {
                break;
            };
            self.remove(&name);
            gone.push(name);
        }
        gone
    }
}

/// The disk tier of one directory.
#[derive(Debug)]
pub struct Disk {
    dir: PathBuf,
    max: AtomicU64,
    index: Mutex<Index>,
    pending: AtomicUsize,
    /// Bumped by every purge: a write that started before one is dropped.
    purges: AtomicU64,
    seq: AtomicU64,
}

/// A `.tmp` file older than this is a write that never ended.
const STALE_TMP: Duration = Duration::from_secs(60);

impl Disk {
    /// Opens (creating, mode 0700) the directory. The index is empty until
    /// [`Disk::scan`] has run.
    pub fn open(dir: &Path, max: u64) -> io::Result<Arc<Self>> {
        fs::create_dir_all(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err(io::Error::other("the cache path is not a directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Arc::new(Self {
            dir: dir.to_owned(),
            max: AtomicU64::new(max),
            index: Mutex::default(),
            pending: AtomicUsize::new(0),
            purges: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn set_max(&self, max: u64) {
        self.max.store(max, Ordering::Relaxed);
        let gone = self
            .index
            .lock()
            .map(|mut i| i.evict(max))
            .unwrap_or_default();
        self.unlink(gone);
    }

    pub fn bytes(&self) -> u64 {
        self.index.lock().map_or(0, |i| i.bytes)
    }

    /// Rebuilds the index from the directory (blocking).
    pub fn scan(&self) {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            tracing::warn!(dir = %self.dir.display(), "cannot read the cache directory");
            return;
        };
        let now = unix_now();
        let mut found = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = e.path();
            if name.ends_with(".tmp") {
                // Left by a crash; one being written now (a request can
                // come before the scan ends) is not removed.
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= STALE_TMP);
                if old {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            let Some(stem) = name.strip_suffix(".c") else {
                continue;
            };
            if stem.len() != 64 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            match read_meta(&path) {
                Some((r, size)) if !expired(r.stored_unix, &r.fresh, now) => {
                    found.push((name.to_owned(), r, size));
                }
                _ => {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        found.sort_by_key(|(_, r, _)| r.stored_unix);
        let n = found.len();
        let gone = match self.index.lock() {
            Ok(mut idx) => {
                for (name, r, size) in found {
                    idx.insert(
                        name.into(),
                        Meta {
                            key: r.key,
                            tenant: r.tenant,
                            vary: r.vary,
                            tags: r.tags,
                            stored_unix: r.stored_unix,
                            fresh: r.fresh,
                            size,
                            tick: 0,
                        },
                    );
                }
                idx.evict(self.max.load(Ordering::Relaxed))
            }
            Err(_) => Vec::new(),
        };
        self.unlink(gone);
        tracing::info!(dir = %self.dir.display(), files = n, "cache directory indexed");
    }

    /// The file of `key` whose variant matches the request, if any.
    pub fn find(&self, key: &str, matches: impl Fn(&VaryKey) -> bool) -> Option<Box<str>> {
        let now = unix_now();
        let mut idx = self.index.lock().ok()?;
        let name = idx
            .by_key
            .get(key)?
            .iter()
            .find(|n| {
                idx.files
                    .get(&***n)
                    .is_some_and(|m| matches(&m.vary) && !expired(m.stored_unix, &m.fresh, now))
            })?
            .clone();
        idx.touch(&name);
        Some(name)
    }

    /// Reads and checks a file (blocking). A damaged file is removed.
    pub fn read(&self, name: &str) -> Option<Record> {
        let path = self.dir.join(name);
        let rec = fs::read(&path).ok().and_then(|b| decode(&b));
        match rec {
            Some(r) if !r.expired(unix_now()) => Some(r),
            _ => {
                if self.index.lock().is_ok_and(|mut i| i.remove(name)) {
                    let _ = fs::remove_file(&path);
                }
                None
            }
        }
    }

    /// Writes a record in the background; skipped when too many writes
    /// are queued or outside a runtime.
    /// Counts the purges so far; a write started with a mark taken before
    /// a purge is dropped (see [`Disk::write_marked`]).
    pub fn purge_mark(&self) -> u64 {
        self.purges.load(Ordering::Acquire)
    }

    /// Writes unless a purge of the disk happened after `mark`.
    pub fn write_marked(self: &Arc<Self>, rec: Record, mark: u64) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_WRITES {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let me = self.clone();
        rt.spawn_blocking(move || {
            if let Err(e) = me.write_now(&rec, mark) {
                tracing::warn!(dir = %me.dir.display(), error = %e, "cache file not written");
            }
            me.pending.fetch_sub(1, Ordering::AcqRel);
        });
    }

    fn write_now(&self, rec: &Record, purges: u64) -> io::Result<()> {
        let name = file_name(&rec.key, &rec.vary);
        let bytes = encode(rec);
        let size = bytes.len() as u64;
        if size > self.max.load(Ordering::Relaxed) / 8 {
            return Ok(());
        }
        let tmp = self.dir.join(format!(
            "{name}.{}.tmp",
            self.seq.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let written = opts.open(&tmp).and_then(|mut f| f.write_all(&bytes));
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let path = self.dir.join(&*name);
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let gone = {
            let Ok(mut idx) = self.index.lock() else {
                return Ok(());
            };
            if self.purges.load(Ordering::Acquire) != purges {
                // A purge ran while this was written: it may have meant it.
                idx.remove(&name);
                drop(idx);
                let _ = fs::remove_file(&path);
                return Ok(());
            }
            idx.insert(
                name,
                Meta {
                    key: rec.key.clone(),
                    tenant: rec.tenant.clone(),
                    vary: rec.vary.clone(),
                    tags: rec.tags.clone(),
                    stored_unix: rec.stored_unix,
                    fresh: rec.fresh,
                    size,
                    tick: 0,
                },
            );
            idx.evict(self.max.load(Ordering::Relaxed))
        };
        self.unlink(gone);
        Ok(())
    }

    /// Removes every file of `key`.
    pub fn remove_key(&self, key: &str) {
        let gone = match self.index.lock() {
            Ok(mut idx) => {
                let names = idx.by_key.get(key).cloned().unwrap_or_default();
                for n in &names {
                    idx.remove(n);
                }
                names
            }
            Err(_) => Vec::new(),
        };
        self.unlink(gone);
    }

    /// Removes a tenant's matching files (see [`super::Cache::purge`]).
    pub fn purge(&self, tenant: &str, filter: &super::PurgeFilter) -> usize {
        self.purges.fetch_add(1, Ordering::AcqRel);
        let gone: Vec<Box<str>> = match self.index.lock() {
            Ok(mut idx) => {
                let names: Vec<Box<str>> = idx
                    .files
                    .iter()
                    .filter(|(_, m)| {
                        &*m.tenant == tenant
                            && filter.hits(
                                super::route_of(&m.key),
                                super::host_of(&m.key),
                                super::path_of(&m.key),
                                &m.tags,
                            )
                    })
                    .map(|(n, _)| n.clone())
                    .collect();
                for n in &names {
                    idx.remove(n);
                }
                names
            }
            Err(_) => Vec::new(),
        };
        let n = gone.len();
        self.unlink(gone);
        n
    }

    fn unlink(&self, names: Vec<Box<str>>) {
        if names.is_empty() {
            return;
        }
        let dir = self.dir.clone();
        let work = move || {
            for n in names {
                let _ = fs::remove_file(dir.join(&*n));
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn_blocking(work);
            }
            Err(_) => work(),
        }
    }
}

fn file_name(key: &str, vary: &VaryKey) -> Box<str> {
    let mut b = Vec::with_capacity(key.len() + 64);
    b.extend_from_slice(key.as_bytes());
    for (n, v) in vary.iter() {
        b.push(0);
        b.extend_from_slice(n.as_str().as_bytes());
        match v {
            Some(v) => {
                b.push(1);
                b.extend_from_slice(v);
            }
            None => b.push(0),
        }
    }
    let d = digest(&SHA256, &b);
    let mut s = String::with_capacity(66);
    for x in d.as_ref() {
        s.push_str(&format!("{x:02x}"));
    }
    s.push_str(".c");
    s.into()
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// The file format, all integers big-endian: magic, stored (u64), ttl,
/// swr, sie (u32 seconds), status (u16), key, tenant, vary (u16 count,
/// then name, presence byte, value), tags (u16 count), headers (u16
/// count, name, value), body (u64 length), SHA-256 of all that precedes.
/// Strings are a u32 length and bytes.
fn encode(r: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(r.body.len() + 1_024);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&r.stored_unix.to_be_bytes());
    for d in [r.fresh.ttl, r.fresh.swr, r.fresh.sie] {
        out.extend_from_slice(&(d.as_secs().min(u64::from(u32::MAX)) as u32).to_be_bytes());
    }
    out.extend_from_slice(&r.status.as_u16().to_be_bytes());
    put_str(&mut out, r.key.as_bytes());
    put_str(&mut out, r.tenant.as_bytes());
    out.extend_from_slice(&(r.vary.len() as u16).to_be_bytes());
    for (n, v) in r.vary.iter() {
        put_str(&mut out, n.as_str().as_bytes());
        match v {
            Some(v) => {
                out.push(1);
                put_str(&mut out, v);
            }
            None => out.push(0),
        }
    }
    out.extend_from_slice(&(r.tags.len() as u16).to_be_bytes());
    for t in r.tags.iter() {
        put_str(&mut out, t.as_bytes());
    }
    out.extend_from_slice(&(r.headers.len().min(MAX_HEADERS) as u16).to_be_bytes());
    for (n, v) in r.headers.iter().take(MAX_HEADERS) {
        put_str(&mut out, n.as_str().as_bytes());
        put_str(&mut out, v.as_bytes());
    }
    out.extend_from_slice(&(r.body.len() as u64).to_be_bytes());
    out.extend_from_slice(&r.body);
    let d = digest(&SHA256, &out);
    out.extend_from_slice(d.as_ref());
    out
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        let mut a = [0; 8];
        a.copy_from_slice(b);
        Some(u64::from_be_bytes(a))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > MAX_STR {
            return None;
        }
        self.take(n)
    }
    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }
}

/// Everything before the headers; `None` if malformed.
fn decode_meta(c: &mut Cursor<'_>) -> Option<Record> {
    if c.take(8)? != MAGIC {
        return None;
    }
    let stored_unix = c.u64()?;
    let ttl = Duration::from_secs(u64::from(c.u32()?));
    let swr = Duration::from_secs(u64::from(c.u32()?));
    let sie = Duration::from_secs(u64::from(c.u32()?));
    let status = StatusCode::from_u16(c.u16()?).ok()?;
    let key: Arc<str> = c.text()?.into();
    let tenant: Arc<str> = c.text()?.into();
    let nv = usize::from(c.u16()?);
    if nv > super::MAX_VARY {
        return None;
    }
    let mut vary = Vec::with_capacity(nv);
    for _ in 0..nv {
        let n = HeaderName::from_bytes(c.bytes()?).ok()?;
        let v = match c.u8()? {
            0 => None,
            1 => Some(c.bytes()?.into()),
            _ => return None,
        };
        vary.push((n, v));
    }
    let nt = usize::from(c.u16()?);
    if nt > super::MAX_TAGS {
        return None;
    }
    let mut tags = Vec::with_capacity(nt);
    for _ in 0..nt {
        tags.push(c.text()?.into());
    }
    Some(Record {
        key,
        tenant,
        vary: vary.into(),
        tags: tags.into(),
        stored_unix,
        fresh: Freshness { ttl, swr, sie },
        status,
        headers: HeaderMap::new(),
        body: Bytes::new(),
    })
}

/// A whole file, checked; `None` if damaged.
fn decode(b: &[u8]) -> Option<Record> {
    let (content, sum) = b.split_at_checked(b.len().checked_sub(32)?)?;
    if digest(&SHA256, content).as_ref() != sum {
        return None;
    }
    let mut c = Cursor(content);
    let mut r = decode_meta(&mut c)?;
    let nh = usize::from(c.u16()?);
    if nh > MAX_HEADERS {
        return None;
    }
    for _ in 0..nh {
        let n = HeaderName::from_bytes(c.bytes()?).ok()?;
        let v = HeaderValue::from_bytes(c.bytes()?).ok()?;
        r.headers.append(n, v);
    }
    let len = usize::try_from(c.u64()?).ok()?;
    if c.0.len() != len {
        return None;
    }
    r.body = Bytes::copy_from_slice(c.0);
    Some(r)
}

/// The leading part of a file and its size (blocking).
fn read_meta(path: &Path) -> Option<(Record, u64)> {
    let f = fs::File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let mut buf = Vec::with_capacity(META_PREFIX);
    f.take(META_PREFIX as u64).read_to_end(&mut buf).ok()?;
    let r = decode_meta(&mut Cursor(&buf))?;
    Some((r, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(key: &str, tenant: &str, tags: &[&str], body: &'static [u8]) -> Record {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        headers.append("x-a", HeaderValue::from_static("1"));
        headers.append("x-a", HeaderValue::from_static("2"));
        Record {
            key: key.into(),
            tenant: tenant.into(),
            vary: vec![(
                HeaderName::from_static("accept-language"),
                Some(b"en".as_slice().into()),
            )]
            .into(),
            tags: tags.iter().map(|t| (*t).into()).collect(),
            stored_unix: unix_now(),
            fresh: Freshness {
                ttl: Duration::from_secs(60),
                swr: Duration::from_secs(5),
                sie: Duration::ZERO,
            },
            status: StatusCode::OK,
            headers,
            body: Bytes::from_static(body),
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ployrix-gw-disk-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn records_round_trip_and_damage_is_detected() {
        let r = rec("t\0r\0h\0/a", "t", &["x"], b"hello");
        let b = encode(&r);
        assert_eq!(decode(&b), Some(r.clone()));
        for i in [0, 9, b.len() / 2, b.len() - 40, b.len() - 1] {
            let mut d = b.clone();
            d[i] ^= 1;
            assert_eq!(decode(&d), None, "flip at {i}");
        }
        assert_eq!(decode(&b[..b.len() - 1]), None);
        assert_eq!(decode(&[]), None);
        let mut prefix = Cursor(&b);
        let m = decode_meta(&mut prefix).expect("meta");
        assert_eq!((m.key, m.tags), (r.key, r.tags));
    }

    #[test]
    fn the_index_stays_within_its_memory_whatever_the_disk_budget() {
        let mut idx = Index::default();
        let key_pad = "q".repeat(1_900);
        let mut gone = 0;
        for i in 0..60_000u32 {
            let key: Arc<str> = format!("t\0r\0h\0/?{key_pad}{i}").into();
            idx.insert(
                format!("{i:08x}").into(),
                Meta {
                    key,
                    tenant: "t".into(),
                    vary: Box::new([]),
                    tags: vec!["tag".into(); 8].into(),
                    stored_unix: 0,
                    fresh: Freshness {
                        ttl: Duration::from_secs(60),
                        swr: Duration::ZERO,
                        sie: Duration::ZERO,
                    },
                    size: 600,
                    tick: 0,
                },
            );
            gone += idx.evict(u64::MAX).len();
            assert!(idx.ram <= INDEX_RAM);
        }
        assert!(gone > 0, "entries were evicted for memory");
        let left: u64 = idx.files.values().map(Meta::ram).sum();
        assert_eq!(left, idx.ram);
    }

    #[test]
    fn files_are_written_found_rescanned_evicted_and_purged() {
        let d = dir("cycle");
        let disk = Disk::open(&d, 64 * 1024 * 1024).expect("open");
        let a = rec("t\0r\0h.test\0/a", "t", &["home"], b"aaaa");
        let b = rec("t\0r\0h.test\0/b", "t", &[], b"bbbb");
        let o = rec("o\0r\0h.test\0/a", "o", &["home"], b"oooo");
        for r in [&a, &b, &o] {
            disk.write_now(r, 0).expect("write");
        }
        let en = |v: &VaryKey| {
            v.iter()
                .all(|(_, v)| v.as_deref() == Some(b"en".as_slice()))
        };
        let name = disk.find(&a.key, en).expect("found");
        assert_eq!(disk.read(&name).expect("read").body, a.body);
        assert!(disk.find(&a.key, |_| false).is_none());

        // A fresh process sees the same files.
        let again = Disk::open(&d, 64 * 1024 * 1024).expect("open");
        again.scan();
        assert_eq!(again.bytes(), disk.bytes());
        let name = again.find(&b.key, en).expect("found");
        assert_eq!(again.read(&name).expect("read").body, b.body);

        // A damaged file is dropped, not served.
        let path = d.join(&*name);
        let mut bytes = fs::read(&path).expect("read");
        let n = bytes.len();
        bytes[n - 5] ^= 1;
        fs::write(&path, bytes).expect("write");
        assert!(again.read(&name).is_none());
        assert!(again.find(&b.key, en).is_none());

        // Purges stay within the tenant.
        assert_eq!(
            again.purge(
                "t",
                &crate::cache::PurgeFilter::new(None, None, &[], &["home".into()])
            ),
            1
        );
        assert!(again.find(&a.key, en).is_none());
        assert!(again.find(&o.key, en).is_some());

        // Eviction by bytes, least recently used first.
        let small = Disk::open(&d, 1).expect("open");
        small.scan();
        assert_eq!(small.bytes(), 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn purging_by_url_matches_the_memory_tier() {
        let d = dir("urls");
        let disk = Disk::open(&d, 64 * 1024 * 1024).expect("open");
        for k in [
            "t\0r\0h.test\0/p",
            "t\0r\0h.test\0/p?x=1",
            "t\0r\0h.test\0/pq",
            "t\0r\0o.test\0/p",
        ] {
            disk.write_now(&rec(k, "t", &[], b"x"), 0).expect("write");
        }
        let f = |host: &str, url: &str| {
            crate::cache::PurgeFilter::new(Some(host), None, &[url.to_owned()], &[])
        };
        assert_eq!(disk.purge("t", &f("h.test", "/p?x=2")), 0);
        assert_eq!(disk.purge("t", &f("h.test", "/p?x=1")), 1);
        assert_eq!(
            disk.purge("t", &f("h.test", "/p")),
            1,
            "the path, and no other"
        );
        assert_eq!(disk.purge("other", &f("h.test", "/pq")), 0, "other tenant");
        assert_eq!(disk.purge("t", &f("h.test", "/pq")), 1);
        assert_eq!(disk.purge("t", &f("o.test", "/p")), 1);
        // A route filter leaves the other routes' files.
        let now = disk.purges.load(Ordering::Acquire);
        for k in ["t\0a\0h.test\0/p", "t\0b\0h.test\0/p"] {
            disk.write_now(&rec(k, "t", &[], b"x"), now).expect("write");
        }
        let route_a = crate::cache::PurgeFilter::new(Some("h.test"), None, &[], &[]).in_route("a");
        assert_eq!(disk.purge("t", &route_a), 1);
        assert_eq!(disk.purge("t", &route_a), 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_scan_keeps_a_file_being_written_and_removes_an_abandoned_one() {
        let d = std::env::temp_dir().join(format!("ployrix-gw-tmp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let disk = Disk::open(&d, 1 << 20).expect("open");
        let fresh = d.join(format!("{}.1.tmp", "a".repeat(64)));
        let old = d.join(format!("{}.2.tmp", "b".repeat(64)));
        fs::write(&fresh, b"x").expect("write");
        let f = fs::File::create(&old).expect("create");
        f.set_modified(SystemTime::now() - 2 * STALE_TMP)
            .expect("mtime");
        drop(f);
        disk.scan();
        assert!(fresh.exists(), "a write in progress");
        assert!(!old.exists(), "a write that never ended");
        let _ = fs::remove_dir_all(&d);
    }

    proptest::proptest! {
        #[test]
        fn decoding_arbitrary_bytes_never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
            let _ = decode(&b);
            let mut with_magic = MAGIC.to_vec();
            with_magic.extend_from_slice(&b);
            let _ = decode_meta(&mut Cursor(&with_magic));
            let _ = decode(&with_magic);
        }
    }
}
