//! The gateway's own requests for its page cache: refreshing the pages a
//! soft purge marked stale, and warming a route's pages (listed paths and
//! the pages of its sitemap) after start, a rule change or a purge of
//! everything, so that visitors rarely wait for the application.
//!
//! These requests are anonymous GETs for the route's own hosts, sent to
//! the route's own upstream through the same path a visitor's miss takes
//! (so the same limits and timeouts apply); no URL read from a sitemap
//! chooses where a request goes, only the path and query of a URL on the
//! route's host is used. They carry no cookies and no credentials, name
//! themselves (`User-Agent: Ployrix-Cache-Warm/1`, `X-Ployrix-Cache-Warm:
//! 1`) and come from the documentation address 192.0.2.1 (TEST-NET-1), so
//! an application never sees 127.0.0.1. What the upstream answers about
//! purging is ignored: the gateway's own requests are not caused by a
//! change of content, and acting on it would loop.
//!
//! Routes with basic authentication or a redirect are not warmed or
//! refreshed: a visitor's request is checked before the cache, ours would
//! not be. Everything else a route does to a request (header rules,
//! rewrite) is applied as for a visitor.

use crate::cache::{self, Cache, Found, Outcome, RefreshJob};
use crate::client::no_body;
use crate::metrics::Metrics;
use crate::proxy::{ConnInfo, Origin, Refresh, Shape};
use crate::router::CompiledRoute;
use crate::snapshot::Snapshot;
use arc_swap::ArcSwap;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, StatusCode};
use ployrix_gateway_config::{CacheWarm, ListenerProtocol};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

/// Requests for the same purge arriving within this are warmed once.
const DEBOUNCE: Duration = Duration::from_secs(2);
/// A sitemap file larger than this is refused.
const MAX_SITEMAP_BYTES: u64 = 2 * 1_024 * 1_024;
/// Sitemap files read per host and run (the index and its children).
const MAX_SITEMAP_FILES: usize = 50;
/// One page, or one sitemap, must be answered within this.
const PAGE_TIMEOUT: Duration = Duration::from_secs(30);
/// A path or query longer than this is not fetched.
const MAX_URL: usize = 2_048;
/// Hosts of one route warmed in one run.
const MAX_WARM_HOSTS: usize = 8;
/// Warm-up requests in flight, all routes together.
const WARM_IN_FLIGHT: usize = 16;
/// Refresh requests in flight, all routes together.
const REFRESH_IN_FLIGHT: usize = 16;
/// The address the gateway's own requests come from (RFC 5737 TEST-NET-1,
/// reserved for documentation: never a real client).
const SELF_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

type RouteKey = (Arc<str>, Arc<str>);

/// A route that is cached and may be warmed, as the snapshot has it.
struct Target {
    route: Arc<CompiledRoute>,
    /// Exact hosts of the route (wildcards are skipped).
    hosts: BTreeSet<String>,
    listener: Arc<str>,
    tls: bool,
}

/// The cached routes of a snapshot by (tenant, route id). A route on
/// several listeners is one target, on an https listener if it has one.
fn targets(snap: &Snapshot) -> BTreeMap<RouteKey, Target> {
    let mut out: BTreeMap<RouteKey, Target> = BTreeMap::new();
    let mut names: Vec<&Arc<str>> = snap.listeners.keys().collect();
    names.sort();
    for name in names {
        let table = &snap.listeners[name];
        let tls = match table.protocol {
            ListenerProtocol::Https => true,
            ListenerProtocol::Http => false,
            ListenerProtocol::Tcp | ListenerProtocol::Udp => continue,
        };
        table.router.each(|host, route| {
            if !route.action.is_cacheable()
                || route
                    .middlewares
                    .as_ref()
                    .is_none_or(|m| m.cache.is_none() || m.gates_requests())
            {
                return;
            }
            let t = out
                .entry((route.tenant.clone(), route.id.clone()))
                .or_insert_with(|| Target {
                    route: route.clone(),
                    hosts: BTreeSet::new(),
                    listener: name.clone(),
                    tls,
                });
            if tls && !t.tls {
                t.listener = name.clone();
                t.tls = true;
            }
            if let Some(h) = host {
                t.hosts.insert(cache::normalize_host(h));
            }
        });
    }
    out
}

/// What a background task needs of the gateway.
#[derive(Clone)]
struct Ctx {
    cache: Arc<Cache>,
    snapshot: Arc<ArcSwap<Snapshot>>,
    requests: Arc<crate::limits::ClientCounter>,
    metrics: Arc<Metrics>,
    /// Limits on the gateway's own requests in flight, all routes together.
    warming: Arc<Semaphore>,
    refreshing: Arc<Semaphore>,
}

impl Ctx {
    /// A connection of the gateway's own on the target's listener; `tls` is
    /// the scheme the upstream is told, which is also the key's.
    fn conn(&self, t: &Target, tls: bool) -> Arc<ConnInfo> {
        Arc::new(ConnInfo {
            on: Arc::new(crate::proxy::ConnShared {
                listener: t.listener.clone(),
                requests: self.requests.clone(),
                metrics: self.metrics.clone(),
            }),
            peer: SocketAddr::new(IpAddr::V4(SELF_ADDR), 0),
            tls,
            sni: None,
            client_cert: Default::default(),
            trusted: None,
            slot: None,
            places: None,
            peer_header: std::sync::OnceLock::new(),
            timers: std::sync::Mutex::new(Vec::new()),
        })
    }
}

fn origin() -> Origin {
    Origin {
        ip: IpAddr::V4(SELF_ADDR),
        trusted: false,
    }
}

fn shape() -> Shape {
    Shape {
        #[cfg(feature = "compression")]
        accepted: crate::compress::Accepted::default(),
        #[cfg(feature = "compression")]
        head: false,
        #[cfg(feature = "compression")]
        client: IpAddr::V4(SELF_ADDR),
        #[cfg(feature = "compression")]
        defer: true,
        warm: true,
    }
}

/// A path (with its query) the gateway may ask for: what a visitor's
/// request would be accepted with, and no `//` in the path.
fn path_ok(pq: &str) -> bool {
    let path = pq.split('?').next().unwrap_or("");
    pq.len() <= MAX_URL && crate::host::path_is_safe(path) && !path.contains("//")
}

/// A route resolved once for a run: the snapshot it was found in and
/// its cache rule.
struct Resolved {
    ctx: Ctx,
    snap: Arc<Snapshot>,
    target: Target,
    policy: Arc<cache::Policy>,
}

impl Resolved {
    fn new(ctx: &Ctx, key: &RouteKey) -> Option<Self> {
        let snap = ctx.snapshot.load_full();
        let target = targets(&snap).remove(key)?;
        let policy = target
            .route
            .middlewares
            .as_ref()
            .and_then(|m| m.cache.clone())?;
        Some(Self {
            ctx: ctx.clone(),
            snap,
            target,
            policy,
        })
    }
}

/// A running warm-up, and what it was started for.
struct Run {
    sig: u64,
    task: JoinHandle<()>,
}

/// The gateway's cache tasks. They stop when this is dropped.
pub struct Background {
    ctx: Ctx,
    runs: Arc<Mutex<HashMap<RouteKey, Run>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for Background {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Background").finish_non_exhaustive()
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Background {
    /// Starts the refresh worker and the warm-up scheduler. Needs a
    /// running tokio runtime.
    pub fn start(
        cache: Arc<Cache>,
        snapshot: Arc<ArcSwap<Snapshot>>,
        requests: Arc<crate::limits::ClientCounter>,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        let me = Arc::new(Self {
            ctx: Ctx {
                cache,
                snapshot,
                requests,
                metrics,
                warming: Arc::new(Semaphore::new(WARM_IN_FLIGHT)),
                refreshing: Arc::new(Semaphore::new(REFRESH_IN_FLIGHT)),
            },
            runs: Arc::default(),
            tasks: Mutex::default(),
        });
        let refresher = tokio::spawn(refresh_worker(me.ctx.clone()));
        let scheduler = tokio::spawn(scheduler(Arc::downgrade(&me)));
        if let Ok(mut t) = me.tasks.lock() {
            t.push(refresher);
            t.push(scheduler);
        }
        me
    }

    /// Tasks running now: the refresh worker, the scheduler and the
    /// warm-ups of routes.
    pub fn running_tasks(&self) -> usize {
        let fixed = self
            .tasks
            .lock()
            .map(|t| t.iter().filter(|h| !h.is_finished()).count())
            .unwrap_or(0);
        let runs = self
            .runs
            .lock()
            .map(|r| r.values().filter(|run| !run.task.is_finished()).count())
            .unwrap_or(0);
        fixed + runs
    }

    /// Cancels everything (shutdown).
    pub fn stop(&self) {
        if let Ok(mut t) = self.tasks.lock() {
            t.drain(..).for_each(|h| h.abort());
        }
        if let Ok(mut r) = self.runs.lock() {
            r.drain().for_each(|(_, run)| run.task.abort());
        }
    }

    /// A configuration was applied: warms the routes that are new or whose
    /// cache rule or hosts changed, and cancels the warm-up of those that
    /// changed or are gone.
    pub fn applied(&self, snap: &Snapshot) {
        let now = targets(snap);
        let Ok(mut runs) = self.runs.lock() else {
            return;
        };
        runs.retain(|k, run| {
            let keep = now.get(k).is_some_and(|t| signature(t) == run.sig);
            if !keep {
                run.task.abort();
            }
            keep
        });
        for (k, t) in now {
            if runs.contains_key(&k) {
                continue;
            }
            let sig = signature(&t);
            if let Some(task) = self.spawn_run(&k, &t, None) {
                runs.insert(k, Run { sig, task });
            }
        }
    }

    /// `hosts`: only these hosts (`None`: all of the route's).
    fn spawn_run(
        &self,
        k: &RouteKey,
        t: &Target,
        hosts: Option<BTreeSet<String>>,
    ) -> Option<JoinHandle<()>> {
        let plan = t.route.middlewares.as_ref()?.cache.as_ref()?.warm.clone()?;
        let (ctx, k) = (self.ctx.clone(), k.clone());
        Some(tokio::spawn(async move {
            warm_route(ctx, k, plan, hosts).await;
        }))
    }

    /// Warms again what a purge of everything of a route, host or tenant
    /// reached: (tenant, route, host), `""` for all.
    fn rewarm(&self, wanted: &[(Box<str>, Box<str>, Box<str>)]) {
        let snap = self.ctx.snapshot.load_full();
        let now = targets(&snap);
        let Ok(mut runs) = self.runs.lock() else {
            return;
        };
        for (k, t) in now {
            let mut hit = false;
            let mut all_hosts = false;
            let mut hosts = BTreeSet::new();
            for (tn, r, h) in wanted {
                if **tn == *k.0 && (r.is_empty() || **r == *k.1) {
                    hit = true;
                    if h.is_empty() {
                        all_hosts = true;
                    } else {
                        hosts.insert(cache::normalize_host(h));
                    }
                }
            }
            if !hit {
                continue;
            }
            if let Some(old) = runs.remove(&k) {
                old.task.abort();
            }
            let sig = signature(&t);
            let only = (!all_hosts).then_some(hosts);
            if let Some(task) = self.spawn_run(&k, &t, only) {
                runs.insert(k, Run { sig, task });
            }
        }
    }
}

/// Changes when the route's cache rule or its hosts do.
fn signature(t: &Target) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    t.route
        .middlewares
        .as_ref()
        .and_then(|m| m.cache.as_ref())
        .map_or(0, |p| p.sig)
        .hash(&mut h);
    t.hosts.hash(&mut h);
    h.finish()
}

/// Waits for purges of everything, then warms (debounced).
async fn scheduler(bg: std::sync::Weak<Background>) {
    let (cache, metrics) = match bg.upgrade() {
        Some(b) => (b.ctx.cache.clone(), b.ctx.metrics.clone()),
        None => return,
    };
    loop {
        cache.warm_requested().await;
        tokio::time::sleep(DEBOUNCE).await;
        for _ in 0..cache.take_warm_dropped().min(1_000) {
            metrics.cache_warm("dropped");
        }
        let wanted = cache.take_warm_requests();
        if wanted.is_empty() {
            continue;
        }
        let Some(b) = bg.upgrade() else { return };
        b.rewarm(&wanted);
    }
}

/// Ends a route's refresh slot, however the task ends.
struct RefreshDone(Arc<Cache>, Box<str>);

impl Drop for RefreshDone {
    fn drop(&mut self) {
        self.0.refresh_done(&self.1);
    }
}

/// Refreshes the pages a soft purge marked, at most
/// [`cache::REFRESH_CONCURRENCY`] per route and [`REFRESH_IN_FLIGHT`] in
/// all at once: a slot is taken before a task is started.
async fn refresh_worker(ctx: Ctx) {
    loop {
        let Ok(permit) = ctx.refreshing.clone().acquire_owned().await else {
            return;
        };
        match ctx.cache.next_refresh() {
            Some((rk, job)) => {
                let done = RefreshDone(ctx.cache.clone(), rk);
                let c = ctx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _done = done;
                    refresh_one(&c, &job).await;
                });
            }
            None => {
                drop(permit);
                ctx.cache.refresh_wanted().await;
            }
        }
    }
}

async fn refresh_one(ctx: &Ctx, job: &RefreshJob) {
    let Some(run) = Resolved::new(ctx, &(job.tenant.clone(), job.route.clone())) else {
        return;
    };
    let Some(headers) = job.headers() else {
        return;
    };
    // Already renewed (by a visitor's request): nothing to do.
    if matches!(ctx.cache.lookup(&job.key, &headers), Found::Fresh(_)) {
        return;
    }
    if !ctx.cache.start_refresh(&job.key) {
        return;
    }
    // After the purge: what this stores is newer than it.
    let generation = ctx.cache.generation(&job.tenant, &job.route);
    let mut done = crate::proxy::refresh(Refresh {
        generation,
        cache: ctx.cache.clone(),
        policy: run.policy.clone(),
        key: job.key.clone(),
        tenant: job.tenant.clone(),
        entry: None,
        headers,
        uri: job.target().to_owned(),
        // The entry's own scheme: an https page is refreshed as https.
        conn: ctx.conn(&run.target, job.https()),
        origin: origin(),
        snap: run.snap.clone(),
        action: run.target.route.action.clone(),
        mw: run.target.route.middlewares.clone(),
        host: job.host().to_owned(),
        shape: shape(),
    });
    let ok = match tokio::time::timeout(ctx.cache.refresh_timeout(), &mut done).await {
        Ok(r) => r.unwrap_or(false),
        Err(_) => {
            // Ends the request and releases the key.
            done.abort();
            false
        }
    };
    ctx.metrics
        .cache_warm(if ok { "refreshed" } else { "failed" });
}

/// Warms one route: for each of its hosts (at most [`MAX_WARM_HOSTS`]),
/// the listed paths and the pages of its sitemap, a few at a time, at
/// most `max_urls` pages in all. The route is resolved once.
async fn warm_route(ctx: Ctx, key: RouteKey, plan: CacheWarm, only: Option<BTreeSet<String>>) {
    // Runs started together (a reload, a purge of many routes) do not all
    // hit the upstreams in the same instant.
    let jitter = ctx.cache.warm_jitter();
    if !jitter.is_zero() {
        use std::hash::BuildHasher;
        let r = std::hash::RandomState::new().hash_one(&key);
        let ms = u64::try_from(jitter.as_millis()).unwrap_or(u64::MAX).max(1);
        tokio::time::sleep(Duration::from_millis(r % ms)).await;
    }
    let Some(run) = Resolved::new(&ctx, &key) else {
        return;
    };
    let run = Arc::new(run);
    let mut budget = plan.max_urls.clamp(1, 2_000) as usize;
    let hosts: Vec<String> = run
        .target
        .hosts
        .iter()
        .filter(|h| only.as_ref().is_none_or(|o| o.contains(*h)))
        .take(MAX_WARM_HOSTS)
        .cloned()
        .collect();
    for host in hosts {
        if budget == 0 {
            break;
        }
        let urls = urls_of(&run, &host, &plan, budget).await;
        budget = budget.saturating_sub(urls.len());
        let urls = Arc::new(urls);
        let next = Arc::new(AtomicUsize::new(0));
        let mut set = JoinSet::new();
        for _ in 0..plan.concurrency.clamp(1, 8) {
            let (run, host) = (run.clone(), host.clone());
            let (urls, next) = (urls.clone(), next.clone());
            set.spawn(async move {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(pq) = urls.get(i) else { return };
                    let Ok(_slot) = run.ctx.warming.clone().acquire_owned().await else {
                        return;
                    };
                    let r = tokio::time::timeout(PAGE_TIMEOUT, warm_page(&run, &host, pq))
                        .await
                        .unwrap_or("failed");
                    run.ctx.metrics.cache_warm(r);
                }
            });
        }
        while set.join_next().await.is_some() {}
    }
}

/// The paths to warm on `host`, at most `max`: the plan's, then the
/// sitemap's.
async fn urls_of(run: &Resolved, host: &str, plan: &CacheWarm, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    fn add(out: &mut Vec<String>, max: usize, p: String) {
        if out.len() < max && path_ok(&p) && !out.contains(&p) {
            out.push(p);
        }
    }
    for p in &plan.paths {
        add(&mut out, max, p.clone());
    }
    if let Some(sm) = &plan.sitemap {
        let mut files = 0usize;
        let Some(root) = fetch_sitemap(run, host, sm, &mut files).await else {
            return out;
        };
        let (locs, index) = locs(&root, host);
        if index {
            for child in locs.into_iter().take(MAX_SITEMAP_FILES) {
                if out.len() >= max {
                    break;
                }
                let Some(xml) = fetch_sitemap(run, host, &child, &mut files).await else {
                    continue;
                };
                // One level: a child that is an index adds nothing.
                let (pages, nested) = self::locs(&xml, host);
                if !nested {
                    for p in pages {
                        add(&mut out, max, p);
                    }
                }
            }
        } else {
            for p in locs {
                add(&mut out, max, p);
            }
        }
    }
    out
}

/// The headers every request of the gateway's own carries.
fn own_headers(host: &str) -> Option<HeaderMap> {
    let mut h = HeaderMap::new();
    h.insert(header::HOST, HeaderValue::from_str(host).ok()?);
    h.insert(
        header::USER_AGENT,
        HeaderValue::from_static(cache::WARM_AGENT),
    );
    h.insert(cache::WARM_HEADER, HeaderValue::from_static("1"));
    Some(h)
}

/// Reads a sitemap from the route's own upstream (not from any URL).
async fn fetch_sitemap(
    run: &Resolved,
    host: &str,
    path: &str,
    files: &mut usize,
) -> Option<bytes::Bytes> {
    if *files >= MAX_SITEMAP_FILES || !path_ok(path) {
        return None;
    }
    *files += 1;
    let _slot = run.ctx.warming.clone().acquire_owned().await.ok()?;
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(no_body())
        .ok()?;
    *req.headers_mut() = own_headers(host)?;
    req.headers_mut().insert(
        header::ACCEPT,
        HeaderValue::from_static("application/xml, text/xml"),
    );
    let conn = run.ctx.conn(&run.target, run.target.tls);
    // Not through `cached`: nothing of it is stored, and the response's
    // purge header is never read.
    let (resp, _, _) = tokio::time::timeout(
        PAGE_TIMEOUT,
        crate::proxy::execute(
            &run.target.route.action,
            req,
            &conn,
            origin(),
            &mut None,
            &run.snap,
            None,
            run.target.route.middlewares.as_deref(),
            host,
            shape(),
        ),
    )
    .await
    .ok()?;
    #[cfg(feature = "compression")]
    if crate::compress::upstream_encoded(resp.headers()) {
        return None;
    }
    if resp.status() != StatusCode::OK {
        return None;
    }
    let body = tokio::time::timeout(
        PAGE_TIMEOUT,
        cache::collect(resp.into_body(), MAX_SITEMAP_BYTES),
    )
    .await
    .ok()??;
    Some(body)
}

/// The name of the document's root element (without a namespace prefix),
/// skipping the declaration, comments and the doctype, whose internal
/// subset may hold `>`.
fn root_element(text: &str) -> &str {
    let mut rest = text;
    loop {
        let Some(i) = rest.find('<') else { return "" };
        rest = &rest[i + 1..];
        if let Some(r) = rest.strip_prefix('?') {
            let Some(j) = r.find("?>") else { return "" };
            rest = &r[j + 2..];
        } else if let Some(r) = rest.strip_prefix("!--") {
            let Some(j) = r.find("-->") else { return "" };
            rest = &r[j + 3..];
        } else if let Some(r) = rest.strip_prefix('!') {
            // `<!DOCTYPE x [ ... ]>`: past the subset when there is one.
            let gt = r.find('>');
            let subset = r.find('[');
            let end = match (subset, gt) {
                (Some(s), Some(g)) if s < g => r[s..].find("]>").map(|j| s + j + 1),
                _ => gt,
            };
            let Some(j) = end else { return "" };
            rest = &r[j + 1..];
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .unwrap_or(rest.len());
            let name = &rest[..end];
            return name.rsplit(':').next().unwrap_or(name);
        }
    }
}

/// The `<loc>` URLs of a sitemap that are on `host`, as paths with their
/// queries, and whether the document is a sitemap index (its root element
/// is `sitemapindex`). A plain scan: no entities are expanded (a URL that
/// has one is skipped), no CDATA, no DTD, no other markup is read.
fn locs(xml: &[u8], host: &str) -> (Vec<String>, bool) {
    let text = String::from_utf8_lossy(xml);
    let index = root_element(&text) == "sitemapindex";
    let mut out = Vec::new();
    let mut rest: &str = &text;
    while let Some(i) = rest.find("<loc>") {
        rest = &rest[i + 5..];
        let Some(j) = rest.find("</loc>") else { break };
        if let Some(p) = local_path(rest[..j].trim(), host) {
            out.push(p);
        }
        rest = &rest[j + 6..];
        if out.len() >= 2_000 {
            break;
        }
    }
    (out, index)
}

/// The path and query of `url` when it is an http(s) URL of `host` and
/// the path is one a visitor's request would be accepted with.
fn local_path(url: &str, host: &str) -> Option<String> {
    if url.len() > MAX_URL + 300 || url.bytes().any(|b| !b.is_ascii_graphic()) {
        return None;
    }
    // No entities, markup or fragments.
    if url
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'#' | b'\\'))
    {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') || cache::normalize_host(authority) != host {
        return None;
    }
    let path = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    path_ok(&path).then_some(path)
}

/// Fetches one page through the cache like a visitor's miss. Returns the
/// result for the metric.
async fn warm_page(run: &Resolved, host: &str, pq: &str) -> &'static str {
    if !path_ok(pq) {
        return "skipped";
    }
    let policy = &run.policy;
    let route = &run.target.route;
    let Ok(mut req) = Request::builder()
        .method(Method::GET)
        .uri(pq)
        .body(no_body())
    else {
        return "skipped";
    };
    let Some(own) = own_headers(host) else {
        return "skipped";
    };
    *req.headers_mut() = own;
    // Only what a visitor's request would be cached for; a path whose
    // query the key would drop is never stored, so it is not fetched.
    if !policy.admits(&req) || policy.key_target(pq).len() != pq.len() {
        return "skipped";
    }
    let headers: HeaderMap = req.headers().clone();
    let cache_key = cache::key(
        &route.tenant,
        &route.id,
        host,
        run.target.tls,
        pq,
        policy.device(&headers),
    );
    let conn = run.ctx.conn(&run.target, run.target.tls);
    let (resp, _, _) = crate::proxy::cached(
        req,
        &conn,
        origin(),
        &mut None,
        &run.snap,
        route,
        host,
        shape(),
        &run.ctx.cache,
        policy,
        None,
    )
    .await;
    let miss = resp
        .headers()
        .get("x-cache")
        .is_some_and(|v| v.as_bytes() == b"MISS");
    let failed = resp.status().is_server_error();
    // The page is stored as its body ends.
    let _ = cache::collect(resp.into_body(), run.ctx.cache.max_object()).await;
    if failed {
        return "failed";
    }
    if miss
        && matches!(
            run.ctx.cache.lookup(&cache_key, &headers),
            Found::Fresh(_) | Found::StaleWhileRevalidate(_)
        )
    {
        run.ctx
            .cache
            .count(&route.tenant, &cache::normalize_host(host), Outcome::Warmed);
        return "warmed";
    }
    "skipped"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_urls_of_the_routes_host_give_paths() {
        let l = |u: &str| local_path(u, "shop.test");
        assert_eq!(l("https://shop.test/a/b/"), Some("/a/b/".into()));
        assert_eq!(l("http://SHOP.test:8080/x?p=1"), Some("/x?p=1".into()));
        assert_eq!(l("https://shop.test"), Some("/".into()));
        assert_eq!(l("https://shop.test?x=1"), Some("/?x=1".into()));
        for bad in [
            "https://evil.test/a",
            "https://shop.test.evil.test/a",
            "https://user@shop.test/a",
            "https://shop.test@evil.test/a",
            "ftp://shop.test/a",
            "//shop.test/a",
            "/a",
            "https://shop.test/a&amp;b",
            "https://shop.test/a#frag",
            "https://shop.test//evil.test/a",
            "https://shop.test/a b",
            "https://shop.test/<x>",
            "https://shop.test/\\x",
        ] {
            assert_eq!(l(bad), None, "{bad}");
        }
        assert_eq!(l(&format!("https://shop.test/{}", "a".repeat(3_000))), None);
    }

    #[test]
    fn a_sitemap_is_scanned_without_expanding_anything() {
        let xml = br#"<?xml version="1.0"?>
<!DOCTYPE urlset [<!ENTITY h "https://evil.test">]>
<urlset>
<url><loc>https://shop.test/a/</loc></url>
<url><loc> https://shop.test/b?x=1 </loc></url>
<url><loc>https://other.test/c/</loc></url>
<url><loc>&h;/d/</loc></url>
<url><loc><![CDATA[https://shop.test/e/]]></loc></url>
<url><loc>https://shop.test/f?a=1&amp;b=2</loc></url>
</urlset>"#;
        let (l, index) = locs(xml, "shop.test");
        assert!(!index);
        assert_eq!(l, ["/a/", "/b?x=1"]);
        let (l, index) = locs(
            b"<sitemapindex><sitemap><loc>https://shop.test/s1.xml</loc></sitemap></sitemapindex>",
            "shop.test",
        );
        assert!(index);
        assert_eq!(l, ["/s1.xml"]);
        // Unterminated: what was read stays, nothing loops.
        assert!(locs(b"<loc>https://shop.test/a", "shop.test").0.is_empty());
    }

    #[test]
    fn paths_a_visitor_would_be_refused_are_not_fetched() {
        let l = |p: &str| local_path(&format!("https://shop.test{p}"), "shop.test");
        for bad in [
            "/a/../b",
            "/..",
            "/%2e%2e/x",
            "/%2E%2e/x",
            "/a/%2e/b",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a%00b",
            "/a//b",
        ] {
            assert_eq!(l(bad), None, "{bad}");
        }
        // The query is not a path: an encoded slash may be in it.
        assert_eq!(l("/a?next=%2Fb"), Some("/a?next=%2Fb".into()));
        assert!(!path_ok("/x/../y") && !path_ok("/x//y") && path_ok("/x/y?z=1"));
        assert!(!path_ok(&format!("/{}", "a".repeat(MAX_URL))));
    }

    #[test]
    fn an_index_is_known_by_its_root_element() {
        let idx = |x: &str| locs(x.as_bytes(), "shop.test").1;
        assert!(idx(
            "<sitemapindex><sitemap><loc>https://shop.test/a.xml</loc></sitemap></sitemapindex>"
        ));
        assert!(idx(
            "<?xml version=\"1.0\"?>\n<!-- c -->\n<sm:sitemapindex xmlns:sm=\"x\"></sm:sitemapindex>"
        ));
        assert!(idx(
            "<!DOCTYPE sitemapindex [<!ENTITY a \"b\">]><sitemapindex/>"
        ));
        // Mentioned, not the root.
        assert!(!idx("<!-- <sitemapindex> --><urlset></urlset>"));
        assert!(!idx(
            "<urlset><url><loc>https://shop.test/<sitemapindex</loc></url></urlset>"
        ));
        assert!(!idx(
            "<!DOCTYPE urlset [<!ENTITY x \"<sitemapindex\">]><urlset/>"
        ));
        assert!(!idx(""));
        assert!(!idx("<?xml"));
    }
}
