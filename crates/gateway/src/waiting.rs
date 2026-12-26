//! Threads for what may wait for storage that does not answer, and files a
//! configuration names, which may be on such storage.
//!
//! The kernel holds whoever asks a silent file server for something, and
//! nobody can take that back. So who asks is a thread that nothing else
//! depends on, and who needs the answer waits for a while and goes on
//! without it.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

/// How long somebody waits for an answer before the storage counts as
/// silent.
pub(crate) const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });

/// How much such a thread needs for itself.
const STACK: usize = 512 * 1024;

/// How long a thread stays when there is nothing to do: storage that
/// answers does not cost a new one for each request.
const STAYS: Duration = Duration::from_secs(5);

type Job = Box<dyn FnOnce() + Send>;

/// Threads with nothing to do. Who has one of these has to send it a job.
static IDLE: Mutex<Vec<(ThreadId, SyncSender<Job>)>> = Mutex::new(Vec::new());

/// Files (and folders) that somebody has waited for in vain, while threads
/// still do.
static STUCK: Mutex<BTreeMap<PathBuf, Stuck>> = Mutex::new(BTreeMap::new());

/// A thread that waits for storage which was taken away since is never
/// answered. So a path is asked for again after this long...
const AGAIN: Duration = Duration::from_secs(10);

/// ...while fewer threads than this wait for it...
const TRIES: usize = 3;

/// ...or at once when something else is mounted there, up to this many.
const MOST: usize = 12;

/// No path is asked for again while so many wait for all of them.
const MOST_OF_ALL: usize = 256;

#[derive(Debug)]
struct Stuck {
    /// Threads that wait.
    threads: usize,
    /// The last one who asked had no answer.
    silent: bool,
    /// When that one did, and what was mounted there.
    asked: Instant,
    mounts: Vec<u64>,
}

impl Stuck {
    /// Whether to ask again, where `all` threads wait for any path.
    fn may_ask(&self, path: &Path, all: usize) -> bool {
        if !self.silent {
            return true;
        }
        all < MOST_OF_ALL
            && ((self.threads < TRIES && self.asked.elapsed() >= AGAIN)
                || (self.threads < MOST && crate::mounts::over(path) != self.mounts))
    }
}

type AllStuck = BTreeMap<PathBuf, Stuck>;

fn may_ask(stuck: &AllStuck, path: &Path) -> bool {
    let all = || stuck.values().map(|s| s.threads).sum();
    (stuck.get(path)).is_none_or(|s| s.may_ask(path, all()))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `most` threads, or a quarter of those this process may have where that is
/// less: at the limit nothing else could start one either.
#[cfg(feature = "hosting")]
pub(crate) fn share_of_threads(most: usize) -> usize {
    use std::sync::LazyLock;
    static MAY: LazyLock<Option<u64>> = LazyLock::new(crate::memory::most_threads);
    let quarter = MAY.map_or(usize::MAX, |n| usize::try_from(n / 4).unwrap_or(usize::MAX));
    quarter.clamp(1, most)
}

/// Has a thread of its own do `job`, at once: it never waits for another
/// job to end. An error: the system has no thread to give.
pub(crate) fn on_a_thread(job: impl FnOnce() + Send + 'static) -> Result<()> {
    let mut job: Job = Box::new(job);
    let idle = lock(&IDLE).pop();
    if let Some((_, next)) = idle {
        match next.send(job) {
            Ok(()) => return Ok(()),
            Err(back) => job = back.0,
        }
    }
    thread::Builder::new()
        .name("gw-waits".to_owned())
        .stack_size(STACK)
        .spawn(move || work(job))?;
    Ok(())
}

fn work(mut job: Job) {
    let (next, jobs) = sync_channel(1);
    let me = thread::current().id();
    loop {
        job();
        lock(&IDLE).push((me, next.clone()));
        job = match jobs.recv_timeout(STAYS) {
            Ok(job) => job,
            Err(_) => {
                let mut idle = lock(&IDLE);
                if let Some(i) = idle.iter().position(|(id, _)| *id == me) {
                    idle.remove(i);
                    return;
                }
                drop(idle);
                // Somebody took it just now: the job is on its way.
                match jobs.recv() {
                    Ok(job) => job,
                    Err(_) => return,
                }
            }
        };
    }
}

/// Has a thread of its own do `work` with the file or folder at `path`, and
/// waits for [`PATIENCE`] at most. While an earlier one still waits for the
/// same path, this fails at once, but for a few that try again ([`AGAIN`]):
/// so each path holds a few threads, and not one more each time.
pub(crate) fn within<T: Send + 'static>(
    path: &Path,
    work: impl FnOnce(&Path) -> T + Send + 'static,
) -> Result<T> {
    {
        let mut stuck = lock(&STUCK);
        if !may_ask(&stuck, path) {
            return Err(still_silent());
        }
        // (The next one has to wait again before it may.)
        if let Some(s) = stuck.get_mut(path) {
            s.asked = Instant::now();
            s.mounts = crate::mounts::over(path);
        }
    }
    let (tell, answer) = sync_channel(1);
    let own = path.to_owned();
    on_a_thread(move || {
        #[cfg(test)]
        tests::before(&own);
        let done = work(&own);
        let mut stuck = lock(&STUCK);
        if tell.send(done).is_err()
            && let Some(waiting) = stuck.get_mut(&own)
        {
            waiting.threads -= 1;
            waiting.silent = false;
            if waiting.threads == 0 {
                stuck.remove(&own);
            }
        }
    })?;
    let done = answer.recv_timeout(PATIENCE);
    // (While this is held the thread cannot tell: it has, or finds that
    // nobody listens any more.)
    let mut stuck = lock(&STUCK);
    if let Ok(done) = done.or_else(|_| answer.try_recv()) {
        if let Some(s) = stuck.get_mut(path) {
            s.silent = false;
        }
        return Ok(done);
    }
    let waiting = stuck.entry(path.to_owned()).or_insert_with(|| Stuck {
        threads: 0,
        silent: true,
        asked: Instant::now(),
        mounts: crate::mounts::over(path),
    });
    waiting.threads += 1;
    waiting.silent = true;
    drop(answer);
    Err(silent())
}

fn silent() -> Error {
    let secs = PATIENCE.as_secs();
    let why = format!("the storage it is on did not answer within {secs} s");
    Error::new(ErrorKind::TimedOut, why)
}

fn still_silent() -> Error {
    let why = "the storage it is on did not answer an earlier read, which still waits; it is \
               tried again after ten seconds, a few times, and when something else is mounted \
               there";
    Error::new(ErrorKind::TimedOut, why)
}

/// Whether a thread waits for `path` in vain, and it is not asked for again
/// yet.
pub(crate) fn is_stuck(path: &Path) -> bool {
    !may_ask(&lock(&STUCK), path)
}

/// Asks for each of `paths`, up to the first that does not answer. Who reads
/// them afterwards, while others wait, hears of that one at once.
pub(crate) fn ask_for(paths: &[PathBuf]) {
    for path in paths {
        let asked = within(path, |p| drop(std::fs::metadata(p)));
        if asked.is_err() {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Paths that a test has not answer.
    static SILENT: Mutex<BTreeMap<PathBuf, Vec<Receiver<()>>>> = Mutex::new(BTreeMap::new());

    pub(super) fn before(path: &Path) {
        let wait = lock(&SILENT).get_mut(path).and_then(Vec::pop);
        if let Some(wait) = wait {
            let _ = wait.recv();
        }
    }

    /// The next one who asks for `path` waits until something is sent, or
    /// the sender is gone.
    pub(crate) fn silence(path: &Path) -> Sender<()> {
        let (answers, wait) = channel();
        let mut all = lock(&SILENT);
        all.entry(path.to_owned()).or_default().push(wait);
        answers
    }

    #[test]
    fn a_file_that_does_not_answer_holds_one_thread() {
        let path = Path::new("/nowhere/one");
        let answers = silence(path);
        let began = Instant::now();
        let first = within(path, |_| 1).expect_err("silent");
        assert_eq!(first.kind(), ErrorKind::TimedOut);
        assert!(began.elapsed() >= PATIENCE);
        assert!(is_stuck(path));
        // (Nothing would hold these: they are not asked.)
        for _ in 0..50 {
            assert!(within(path, |_| 2).is_err());
        }
        assert_eq!(within(Path::new("/nowhere/two"), |_| 3).expect("asked"), 3);
        answers.send(()).expect("it waits");
        while is_stuck(path) {
            assert!(began.elapsed() < PATIENCE * 10);
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(within(path, |_| 4).expect("asked"), 4);
    }

    fn wait_until_free(path: &Path) {
        while lock(&STUCK).contains_key(path) {
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Storage that was taken away never answers who asked it. What is there
    /// now is found all the same, and no path takes a thread each time.
    #[test]
    fn a_file_is_asked_for_again() {
        let path = Path::new("/nowhere/again");
        let long_ago = || {
            let mut stuck = lock(&STUCK);
            let s = stuck.get_mut(path).expect("stuck");
            s.asked = s.asked.checked_sub(AGAIN).expect("long up");
        };
        let mut answers = Vec::new();
        for _ in 0..TRIES {
            answers.push(silence(path));
            assert!(within(path, |_| 1).is_err());
            let why = within(path, |_| 1).expect_err("not yet").to_string();
            assert!(why.contains("earlier read"), "{why}");
            long_ago();
        }
        assert!(is_stuck(path) && within(path, |_| 1).is_err(), "no more");
        // Something else is mounted there.
        crate::mounts::tests::put(path, 7);
        assert!(!is_stuck(path));
        for _ in 0..3 {
            assert_eq!(within(path, |_| 2).expect("asked"), 2);
        }
        // That goes silent, too.
        answers.push(silence(path));
        assert!(within(path, |_| 1).is_err());
        assert!(is_stuck(path));
        assert_eq!(lock(&STUCK)[path].threads, TRIES + 1);
        drop(answers);
        wait_until_free(path);
        assert_eq!(within(path, |_| 3).expect("asked"), 3);
    }

    /// A configuration that names a file which does not answer is refused
    /// after a while, the next one at once. Meanwhile the control lock is
    /// free: who asks for the status is answered.
    #[tokio::test]
    async fn an_apply_does_not_wait_for_ever_for_a_file() {
        let pair = |path: &Path| serde_json::json!([{"name": "c", "hosts": ["a.test"], "cert_path": path, "key_path": path.with_extension("key")}]);
        let silent = |name: &str| std::env::temp_dir().join(format!("pgw-silent-{name}"));
        let cfg = |errors: Option<&Path>, more: serde_json::Value| {
            let mut route = serde_json::json!({"id": "r", "tenant": "t", "listeners": ["web"],
                "hosts": ["a.test"], "action": {"type": "redirect", "to": "https://b.test", "status": 302}});
            if let Some(dir) = errors {
                route["middlewares"] =
                    serde_json::json!({"errors": {"status": ["404"], "dir": dir}});
            }
            let mut doc = serde_json::json!({"version": 1, "routes": [route],
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}]});
            for (key, value) in more.as_object().expect("object") {
                doc[key] = value.clone();
            }
            serde_json::from_value::<ployrix_gateway_config::GatewayConfig>(doc).expect("parses")
        };
        let (errors, certificate, list) = (silent("errors"), silent("cert"), silent("list"));
        #[cfg_attr(not(feature = "geoip"), allow(unused_mut))]
        let mut all = vec![
            (errors.clone(), cfg(Some(&errors), serde_json::json!({}))),
            (
                certificate.clone(),
                cfg(
                    None,
                    serde_json::json!({"certificates": pair(&certificate)}),
                ),
            ),
            (
                list.clone(),
                cfg(None, serde_json::json!({"blocklist": {"sources": [list]}})),
            ),
        ];
        #[cfg(feature = "geoip")]
        for field in ["database", "asn_database"] {
            let path = silent(field);
            let mut more = serde_json::json!({"geoip": {field: path}});
            if field == "asn_database" {
                more["blocklist"] = serde_json::json!({"asns": [64500]});
            }
            all.push((path, cfg(None, more)));
        }
        let gateway = crate::Gateway::new(None);
        for (path, cfg) in all {
            let answers = (silence(&path), silence(&path.with_extension("key")));
            let apply = tokio::spawn({
                let (gateway, cfg) = (gateway.clone(), cfg.clone());
                async move { gateway.apply(cfg).await }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            let began = Instant::now();
            let _ = gateway.status().await;
            assert!(
                began.elapsed() < PATIENCE / 2,
                "{path:?}: {:?}",
                began.elapsed()
            );
            let why = apply.await.expect("task").expect_err("refused").to_string();
            assert!(why.contains("did not answer"), "{why}");
            assert!(why.contains(&*path.to_string_lossy()), "{why}");
            assert!(
                began.elapsed() < PATIENCE * 3,
                "{path:?}: {:?}",
                began.elapsed()
            );
            let began = Instant::now();
            assert!(gateway.apply(cfg).await.is_err());
            assert!(
                began.elapsed() < PATIENCE / 2,
                "{path:?}: {:?}",
                began.elapsed()
            );
            drop(answers);
        }
    }

    /// No job waits for another, and threads are used again.
    #[test]
    fn each_job_has_its_own_thread() {
        let (tell, told) = channel();
        let mut hold = Vec::new();
        for i in 0..20 {
            let (go, wait) = channel::<()>();
            hold.push(go);
            let tell = tell.clone();
            on_a_thread(move || {
                tell.send((i, thread::current().id())).expect("told");
                let _ = wait.recv();
            })
            .expect("a thread");
        }
        let mut ids: Vec<_> = (0..20).map(|_| told.recv().expect("all").1).collect();
        ids.sort_by_key(|id| format!("{id:?}"));
        ids.dedup();
        assert_eq!(ids.len(), 20);
        drop(hold);
        // (One that was made for this counts as well. On a busy computer it
        // takes a while until a thread that has told is free.)
        let again = (0..10_000).any(|_| {
            let tell = tell.clone();
            on_a_thread(move || tell.send((0, thread::current().id())).expect("told"))
                .expect("a thread");
            let id = told.recv().expect("told").1;
            thread::sleep(Duration::from_millis(1));
            let known = ids.contains(&id);
            ids.push(id);
            known
        });
        assert!(again, "none was used again");
    }
}
