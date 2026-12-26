//! UDP routing for `udp` listeners.
//!
//! UDP has no connections, so the gateway keeps a session for each client
//! (its address and port): a socket of its own toward one target, whose
//! answers go back to that client. A session ends when nothing has gone
//! either way for a while.
//!
//! The address a datagram comes from is easily forged, and each one from a
//! new address costs a session. Nothing here proves who a client is, so a
//! place is never anyone's to keep: a session is fresh until its client has
//! sent again after an answer, fresh ones end sooner, and at a limit the
//! oldest of them makes room, or else the client that has been quiet for
//! longest. What all listeners share is taken from the one with the most.
//! For the same reason what a client does or leaves out says nothing about
//! a target's health, and its sessions do not count as its connections.
//!
//! On Linux every connection worker has a socket of its own on the
//! listener's address (`SO_REUSEPORT`). The kernel gives all datagrams of a
//! client to the same one, so a session stays with its worker.

use crate::balancer::{Attempt, Tried};
use crate::metrics::UpstreamError;
use crate::overload::{Gate, Permit};
use crate::server::DataPlane;
use crate::snapshot::{Snapshot, UpstreamRt};
use arc_swap::ArcSwap;
use nix::sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage};
use nix::sys::socket::{setsockopt, sockopt};
use ployrix_gateway_config::UdpRoute;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use socket2::SockRef;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd as _;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

/// Room for the largest datagram there is.
const DATAGRAM: usize = 65_536;
/// How long a fresh session is kept without a datagram, as NAT devices do.
const FRESH: Duration = Duration::from_secs(30);
/// The same while the gateway stops: answers still on their way arrive.
const DRAINING: Duration = Duration::from_secs(2);
/// A target that never answered a client is left after this long, when
/// others of its route have had answers.
const SILENT: Duration = Duration::from_secs(10);
/// A client that has sent within this time keeps its place at a limit.
const ACTIVE: Duration = Duration::from_secs(1);
/// So many clients are looked at for the one that has been quiet longest.
const LOOKED_AT: usize = 16;
/// Datagrams handled in one go before others have their turn.
const BURST: usize = 32;
/// The first datagram is kept until its answer, for another target when
/// the first refuses it; not a larger one.
const KEPT: usize = 2048;
/// Between two lines of the log about the same trouble.
const TELL_AGAIN: Duration = Duration::from_secs(60);
/// Asked of the kernel for a listener's socket, which bursts of all clients
/// share. It gives what `net.core.rmem_max` allows.
const RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

thread_local! {
    /// Where datagrams are read; what is in it never outlives the reading.
    static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; DATAGRAM].into_boxed_slice());
}

#[derive(Debug)]
pub struct UdpRouteRt {
    pub id: Arc<str>,
    pub upstream: Arc<str>,
    pub idle: Duration,
    /// A client has had an answer. Some protocols have none, and then
    /// silence says nothing about a target.
    answers: AtomicBool,
}

impl UdpRouteRt {
    pub fn new(r: &UdpRoute) -> Self {
        Self {
            id: r.id.as_str().into(),
            upstream: r.upstream.as_str().into(),
            idle: Duration::from_secs(r.idle_timeout_seconds),
            answers: AtomicBool::new(false),
        }
    }
}

/// Binds up to `sockets` sockets to `address`.
pub(crate) fn bind(address: SocketAddr, sockets: usize) -> io::Result<Vec<std::net::UdpSocket>> {
    let new = |address: SocketAddr| {
        let domain = socket2::Domain::for_address(address);
        let s = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
        s.set_nonblocking(true)?;
        let _ = s.set_recv_buffer_size(RECEIVE_BUFFER);
        // On every address of the host: the one a client has sent to is
        // needed, for the answer to come from it.
        match address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                setsockopt(&s, sockopt::Ipv4PacketInfo, &true)?;
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                setsockopt(&s, sockopt::Ipv6RecvPacketInfo, &true)?;
            }
            _ => {}
        }
        io::Result::Ok(s)
    };
    // Alone at first, as for TCP: an address in use is an error.
    let first = new(address)?;
    first.bind(&address.into())?;
    let first = std::net::UdpSocket::from(first);
    let address = first.local_addr()?;
    let mut all = vec![first];
    if cfg!(target_os = "linux") && sockets > 1 {
        setsockopt(&all[0], sockopt::ReusePort, &true)?;
        for _ in 1..sockets {
            let one_more = new(address).and_then(|s| {
                setsockopt(&s, sockopt::ReusePort, &true)?;
                s.bind(&address.into())?;
                Ok(std::net::UdpSocket::from(s))
            });
            match one_more {
                Ok(s) => all.push(s),
                Err(e) => {
                    tracing::debug!(%address, error = %e, "no further UDP socket");
                    break;
                }
            }
        }
    }
    Ok(all)
}

/// What the UDP listeners of a gateway share.
pub(crate) struct Shared {
    /// Where the gateway itself sends from: its sockets toward targets, and
    /// those of its listeners. An answer to one of them would go round.
    own: Mutex<HashMap<SocketAddr, usize>>,
    /// Sessions per client. Not its connections: whoever writes its address
    /// on datagrams would use those up.
    clients: Arc<crate::limits::ClientCounter>,
    /// Sessions of all listeners. Each has a port and a file of its own,
    /// which the rest of the gateway needs too.
    open: Arc<Gate>,
    fronts: Mutex<Vec<Weak<Shard>>>,
    started: Instant,
    told: Told,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            own: Mutex::default(),
            clients: Arc::default(),
            open: Gate::new(most_sessions(), 0, Duration::ZERO),
            fronts: Mutex::default(),
            started: Instant::now(),
            told: Told::default(),
        }
    }
}

impl Shared {
    fn enter(&self, a: SocketAddr) {
        *lock(&self.own).entry(a).or_insert(0) += 1;
    }

    fn leave(&self, a: SocketAddr) {
        let mut own = lock(&self.own);
        if let Some(n) = own.get_mut(&a) {
            *n -= 1;
            if *n == 0 {
                own.remove(&a);
            }
        }
    }

    /// Whether the gateway itself sends from `a`; `here` is an address of
    /// this host.
    fn is_own(&self, a: SocketAddr, here: IpAddr) -> bool {
        let own = lock(&self.own);
        let any = |ip: IpAddr| own.contains_key(&SocketAddr::new(ip, a.port()));
        own.contains_key(&a)
            || ((a.ip().is_loopback() || a.ip() == here)
                && (any(Ipv4Addr::UNSPECIFIED.into()) || any(Ipv6Addr::UNSPECIFIED.into())))
    }

    /// Ends sessions until UDP has no more than its share of the
    /// connections, after the limit was lowered: always one of the listener
    /// that has the most, there those that nobody answered first, then the
    /// quietest. Clients that go on would else keep the
    /// places connections should have.
    pub(crate) fn give_back(&self, connections: &Gate) {
        let Some(most) = connections.modest_share() else {
            return;
        };
        let over = self.open.count().saturating_sub(most);
        if over == 0 {
            return;
        }
        let shards = self.shards();
        let mut ended = 0;
        while ended < over {
            // Of the listener that has the most.
            let of = shards.iter().max_by_key(|s| s.slots.count());
            let Some(of) = of.filter(|_| self.open.count() > most) else {
                break;
            };
            let first = [Goes::Fresh, Goes::Quiet(Duration::ZERO)]
                .into_iter()
                .find_map(|goes| {
                    (shards.iter().filter(|s| s.is_of(of)))
                        .find_map(|s| Some((s, lock(&s.table).first(goes, None, s.now())?)))
                });
            let Some((shard, first)) = first else { break };
            shard.count(&first.route.id, "replaced");
            drop(shard.end(&first));
            ended += 1;
        }
        tracing::info!(ended, "ended UDP sessions for a lower connection limit");
    }

    /// The listeners' sockets.
    fn shards(&self) -> Vec<Arc<Shard>> {
        lock(&self.fronts)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }
}

/// Most sessions of all listeners together: three quarters of the ports the
/// system gives out by itself, and half of the files that may be open.
fn most_sessions() -> usize {
    // Of macOS, and the smaller of the two.
    const PORTS: usize = 16_384;
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range");
    let range = range.ok().and_then(|r| {
        let mut ends = r.split_whitespace().map(str::parse::<usize>);
        let (first, last) = (ends.next()?.ok()?, ends.next()?.ok()?);
        (last + 1).checked_sub(first)
    });
    let files = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE);
    let files = files.map_or(1024, |(soft, _)| {
        usize::try_from(soft).unwrap_or(usize::MAX)
    });
    (range.unwrap_or(PORTS) / 4 * 3).min(files / 2).max(16)
}

/// When something was last logged that anybody can cause: one line for many.
#[derive(Debug, Default)]
struct Told(AtomicU64);

impl Told {
    /// Whether it is time for another line, `now` being on the same clock
    /// each time.
    fn again(&self, now: u64) -> bool {
        let last = self.0.load(Ordering::Relaxed);
        let again = last == 0 || now.saturating_sub(last) > millis(TELL_AGAIN);
        if again {
            self.0.store(now.max(1), Ordering::Relaxed);
        }
        again
    }
}

/// Serves `sockets`, each on its worker, until `stop`.
pub(crate) fn start(
    name: &Arc<str>,
    sockets: Vec<std::net::UdpSocket>,
    plane: &DataPlane,
    slots: &Arc<Gate>,
    stop: &watch::Receiver<bool>,
) -> io::Result<()> {
    let several = sockets.len() > 1;
    for (i, socket) in sockets.into_iter().enumerate() {
        let runtime = plane.workers.runtime(i).filter(|_| several).cloned();
        let runtime = runtime.unwrap_or_else(tokio::runtime::Handle::current);
        let front = {
            let _on = runtime.enter();
            Front::new(socket, &plane.udp)?
        };
        let shard = Arc::new(Shard {
            name: name.clone(),
            front,
            started: Instant::now(),
            table: Mutex::default(),
            next: AtomicU64::new(0),
            slots: slots.clone(),
            draining: AtomicBool::new(false),
            empty: Notify::new(),
            told: Told::default(),
            counters: Counters::new(plane, name),
            plane: plane.clone(),
        });
        {
            let mut fronts = lock(&plane.udp.fronts);
            fronts.retain(|f| f.strong_count() > 0);
            fronts.push(Arc::downgrade(&shard));
        }
        runtime.spawn(receive(shard, stop.clone()));
    }
    Ok(())
}

/// One end of a session: the client's address and, where the listener is on
/// every address of the host, the one it sent to.
type Place = (SocketAddr, Option<IpAddr>);

/// A listener's socket.
#[derive(Debug)]
struct Front {
    socket: UdpSocket,
    local: SocketAddr,
    shared: Arc<Shared>,
}

impl Drop for Front {
    fn drop(&mut self) {
        self.shared.leave(self.local);
    }
}

impl Front {
    fn new(socket: std::net::UdpSocket, shared: &Arc<Shared>) -> io::Result<Self> {
        let local = socket.local_addr()?;
        let socket = UdpSocket::from_std(socket)?;
        shared.enter(local);
        Ok(Self {
            socket,
            local,
            shared: shared.clone(),
        })
    }

    /// The next datagram that is there.
    fn receive(&self, buf: &mut [u8], control: &mut [u8]) -> io::Result<(usize, Place)> {
        if !self.local.ip().is_unspecified() {
            return self
                .socket
                .try_recv_from(buf)
                .map(|(n, from)| (n, (from, None)));
        }
        self.socket.try_io(Interest::READABLE, || {
            let mut data = [IoSliceMut::new(buf)];
            let got = socket::recvmsg::<SockaddrStorage>(
                self.socket.as_raw_fd(),
                &mut data,
                Some(control),
                MsgFlags::empty(),
            )?;
            let mut to = None;
            for c in got.cmsgs()? {
                to = match c {
                    ControlMessageOwned::Ipv4PacketInfo(i) => {
                        let ip = |a: libc::in_addr| Ipv4Addr::from(a.s_addr.to_ne_bytes());
                        let (local, header) = (ip(i.ipi_spec_dst), ip(i.ipi_addr));
                        // (A broadcast's destination cannot answer.)
                        Some(IpAddr::V4(if local.is_unspecified() {
                            header
                        } else {
                            local
                        }))
                    }
                    ControlMessageOwned::Ipv6PacketInfo(i) => {
                        Some(IpAddr::V6(Ipv6Addr::from(i.ipi6_addr.s6_addr)))
                    }
                    _ => to,
                };
            }
            let to = to.filter(|ip| !ip.is_multicast());
            let from = got.address.as_ref().and_then(address_of);
            let from = from.ok_or(ErrorKind::InvalidData)?;
            Ok((got.bytes, (from, to)))
        })
    }

    /// Sends to a client, from the address it had sent to.
    fn send(&self, (client, own): &Place, data: &[u8]) -> io::Result<()> {
        let Some(own) = own else {
            return SockRef::from(&self.socket)
                .send_to(data, &(*client).into())
                .map(drop);
        };
        let to = SockaddrStorage::from(*client);
        let data = [IoSlice::new(data)];
        let send = |from: ControlMessage<'_>| {
            let fd = self.socket.as_raw_fd();
            socket::sendmsg(fd, &data, &[from], MsgFlags::empty(), Some(&to))
        };
        match own {
            IpAddr::V4(ip) => {
                let ip = libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                };
                send(ControlMessage::Ipv4PacketInfo(&libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: ip,
                    ipi_addr: ip,
                }))
            }
            IpAddr::V6(ip) => send(ControlMessage::Ipv6PacketInfo(&libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
                ipi6_ifindex: 0,
            })),
        }?;
        Ok(())
    }

    /// The address a datagram went to.
    fn asked(&self, (_, own): &Place) -> IpAddr {
        own.unwrap_or_else(|| self.local.ip()).to_canonical()
    }
}

fn address_of(a: &SockaddrStorage) -> Option<SocketAddr> {
    let v4 = a.as_sockaddr_in().map(|a| SocketAddr::from(*a));
    v4.or_else(|| a.as_sockaddr_in6().map(|a| SocketAddr::from(*a)))
}

#[derive(Debug)]
struct Counters {
    received: Counter,
    sent: Counter,
    dropped: Counter,
    open: Gauge,
}

impl Counters {
    fn new(plane: &DataPlane, name: &str) -> Self {
        Self {
            received: plane.metrics.udp_datagrams(name, "received"),
            sent: plane.metrics.udp_datagrams(name, "sent"),
            dropped: plane.metrics.udp_datagrams(name, "dropped"),
            open: plane.metrics.connections(name),
        }
    }
}

/// One socket of a listener, with its sessions.
struct Shard {
    name: Arc<str>,
    front: Front,
    /// The start of its clock.
    started: Instant,
    table: Mutex<Table>,
    next: AtomicU64,
    slots: Arc<Gate>,
    draining: AtomicBool,
    /// The last session has ended.
    empty: Notify,
    /// When a loop was last logged.
    told: Told,
    counters: Counters,
    plane: DataPlane,
}

type Sessions = HashMap<Place, Arc<Session>>;

#[derive(Default)]
struct Table {
    sessions: Sessions,
    all: Order,
    clients: HashMap<IpAddr, Client>,
}

/// What one client address has open.
#[derive(Default)]
struct Client {
    open: usize,
    order: Order,
}

/// Sessions in the order they came to be what they are, to find the one
/// that goes first. Ended ones stay in it until they are met or tidied up.
#[derive(Default)]
struct Order {
    fresh: Queue,
    talking: Queue,
}

#[derive(Default)]
struct Queue(VecDeque<(Place, u64)>);

impl Queue {
    fn push(&mut self, s: &Session, open: &Sessions, most: usize, fresh: bool) {
        self.0.push_back((s.place, s.id));
        if self.0.len() > 2 * most + 16 {
            self.0.retain(|at| find(open, at, fresh).is_some());
        }
    }
}

/// The session a queue names, if it is there and still what it was.
fn find<'a>(
    open: &'a Sessions,
    (place, id): &(Place, u64),
    fresh: bool,
) -> Option<&'a Arc<Session>> {
    open.get(place)
        .filter(|s| s.id == *id && s.is_open() && s.is_fresh() == fresh)
}

/// Which session makes room.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goes {
    /// The oldest fresh one.
    Fresh,
    /// The one whose client has been quiet for longest, and for so long.
    Quiet(Duration),
}

impl Order {
    fn first(&mut self, goes: Goes, open: &Sessions, now: u64) -> Option<Arc<Session>> {
        match goes {
            Goes::Fresh => loop {
                let at = self.fresh.0.pop_front()?;
                if let Some(s) = find(open, &at, true) {
                    return Some(s.clone());
                }
            },
            Goes::Quiet(least) => {
                let mut quietest: Option<&Arc<Session>> = None;
                let mut looked_at = 0;
                for _ in 0..self.talking.0.len() {
                    let at = self.talking.0.pop_front()?;
                    let Some(s) = find(open, &at, false) else {
                        continue;
                    };
                    self.talking.0.push_back(at);
                    if quietest.is_none_or(|q| s.heard() < q.heard()) {
                        quietest = Some(s);
                    }
                    looked_at += 1;
                    if looked_at == LOOKED_AT {
                        break;
                    }
                }
                quietest
                    .filter(|s| now.saturating_sub(s.heard()) >= millis(least))
                    .cloned()
            }
        }
    }
}

impl Table {
    fn insert(&mut self, s: &Arc<Session>) {
        self.sessions.insert(s.place, s.clone());
        let c = self.clients.entry(s.client()).or_default();
        c.open += 1;
        c.order.fresh.push(s, &self.sessions, c.open, true);
        (self.all.fresh).push(s, &self.sessions, self.sessions.len(), true);
    }

    /// Its client has sent again after an answer.
    fn talks(&mut self, s: &Session) {
        if let Some(c) = self.clients.get_mut(&s.client()) {
            c.order.talking.push(s, &self.sessions, c.open, false);
        }
        (self.all.talking).push(s, &self.sessions, self.sessions.len(), false);
    }

    /// Whether it was there.
    fn remove(&mut self, s: &Session) -> bool {
        if self.sessions.get(&s.place).is_none_or(|x| x.id != s.id) {
            return false;
        }
        self.sessions.remove(&s.place);
        let client = s.client();
        if let Some(c) = self.clients.get_mut(&client) {
            c.open -= 1;
            if c.open == 0 {
                self.clients.remove(&client);
            }
        }
        true
    }

    /// The session that goes first, of `client` alone if one is given.
    fn first(&mut self, goes: Goes, client: Option<IpAddr>, now: u64) -> Option<Arc<Session>> {
        let order = match client {
            None => &mut self.all,
            Some(c) => &mut self.clients.get_mut(&c)?.order,
        };
        order.first(goes, &self.sessions, now)
    }
}

/// What a session holds of the limits.
#[derive(Debug)]
struct Held {
    _client: Option<crate::limits::Slot>,
    _here: Permit,
    _upstream: Option<Permit>,
    /// Among all UDP clients, and among those and all connections.
    shared: [Permit; 2],
}

/// Which limit was met.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Full {
    /// The client's own.
    Client,
    /// The listener's, or its upstream's.
    Here,
    Upstream,
    /// What all listeners share.
    Everywhere,
}

/// The client has sent, and waits for an answer.
const ASKED: u8 = 0;
/// It has had one.
const ANSWERED: u8 = 1;
/// It has sent again after one.
const TALKS: u8 = 2;

/// Why a session looks for another target.
const REFUSED: u8 = 1;
/// The client says that nothing came back, which only it knows.
const UNHEARD: u8 = 2;

struct Session {
    id: u64,
    place: Place,
    route: Arc<UdpRouteRt>,
    up: Arc<UpstreamRt>,
    /// The way to its target; answers from anywhere else do not arrive.
    line: ArcSwap<Line>,
    aim: Mutex<Aim>,
    held: Mutex<Option<Held>>,
    stage: AtomicU8,
    /// The last datagram either way, on the shard's clock.
    last: AtomicU64,
    /// The client's last.
    heard: AtomicU64,
    /// When its target was chosen.
    aimed: AtomicU64,
    /// The configuration it was last found to agree with.
    generation: AtomicU64,
    idle: AtomicU64,
    closed: AtomicBool,
    /// Another target is wanted, and why; 0: none.
    leaves: AtomicU8,
    /// It is closed or leaves its target, or the gateway stops.
    woken: Notify,
}

/// A session's target.
struct Aim {
    /// Where `attempt` and `tried` are from.
    up: Arc<UpstreamRt>,
    attempt: Attempt,
    tried: Tried,
    moves: usize,
    /// The one datagram sent so far.
    unheard: Option<Box<[u8]>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A socket that talks to one target alone.
#[derive(Debug)]
struct Line {
    socket: UdpSocket,
    from: Option<SocketAddr>,
    shared: Arc<Shared>,
}

impl Line {
    fn new(
        socket: std::net::UdpSocket,
        target: SocketAddr,
        shared: &Arc<Shared>,
    ) -> io::Result<Self> {
        socket.connect(target)?;
        let from = socket.local_addr().ok();
        let socket = UdpSocket::from_std(socket)?;
        if let Some(a) = from {
            shared.enter(a);
        }
        Ok(Self {
            socket,
            from,
            shared: shared.clone(),
        })
    }

    /// Until there is an answer, or the news that nobody is there: Linux
    /// tells the second as an error alone, with nothing to read.
    async fn ready(&self) -> io::Result<()> {
        let news = Interest::READABLE | Interest::ERROR;
        self.socket.ready(news).await.map(drop)
    }

    /// The next of them that is there.
    fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read = || {
            socket::recv(self.socket.as_raw_fd(), buf, MsgFlags::empty()).map_err(io::Error::from)
        };
        // One after the other: `try_io` finds nothing ready for both at once.
        match self.socket.try_io(Interest::READABLE, &mut read) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                self.socket.try_io(Interest::ERROR, &mut read)
            }
            got => got,
        }
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        if let Some(a) = self.from {
            self.shared.leave(a);
        }
    }
}

/// A target of `up` for `client` that is not one of `tried`, and a line to
/// it.
fn aim(
    up: &UpstreamRt,
    client: IpAddr,
    tried: &mut Tried,
    shared: &Arc<Shared>,
) -> Option<(Line, Attempt)> {
    for _ in 0..Tried::MOST {
        let Some(mut attempt) = up.balancer.pick(client, tried) else {
            break;
        };
        // (Validation keeps other kinds of targets out of udp routes.)
        let Some(target) = attempt.address.tcp() else {
            tried.push(&attempt);
            continue;
        };
        let any = match target {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = std::net::UdpSocket::bind((any, 0)).and_then(|s| {
            s.set_nonblocking(true)?;
            Ok(s)
        });
        let socket = match socket {
            Ok(s) => s,
            // The gateway's own trouble (no more open files).
            Err(e) => {
                if shared.told.again(millis(shared.started.elapsed())) {
                    tracing::warn!(upstream = %up.id, error = %e, "no UDP socket");
                }
                return None;
            }
        };
        match Line::new(socket, target, shared) {
            // (`tried` is open-ended: silence says nothing about the target,
            // for the client may have sent what is not answered.)
            Ok(line) => return Some((line, attempt)),
            Err(e) => {
                tracing::debug!(upstream = %up.id, %target, error = %e, "no way to the target");
                attempt.report(false);
                up.metrics.upstream_error(&up.id, UpstreamError::Connect);
                tried.push(&attempt);
            }
        }
    }
    up.metrics
        .upstream_error(&up.id, UpstreamError::NoHealthyTarget);
    None
}

/// What reading a target's answers came to.
enum Back {
    /// All of them are on their way.
    Done,
    /// There may be more.
    More,
    /// The client's side takes no more now; the one that is left.
    Held(Vec<u8>),
    /// Nobody is there.
    Refused,
    /// The configuration no longer sends its client there.
    Over,
    Failed(io::Error),
}

/// Whether the network says that a target cannot be had.
fn nobody_there(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable
    )
}

impl Session {
    fn client(&self) -> IpAddr {
        crate::limits::client_key(self.place.0.ip())
    }

    fn is_fresh(&self) -> bool {
        self.stage.load(Ordering::Relaxed) != TALKS
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Relaxed)
    }

    /// When its client last sent, on the shard's clock.
    fn heard(&self) -> u64 {
        self.heard.load(Ordering::Relaxed)
    }

    /// Ends it: at once for the limits, whose places it returns, soon for
    /// its task.
    fn close(&self) -> Option<Held> {
        self.closed.store(true, Ordering::Release);
        let held = lock(&self.held).take();
        self.woken.notify_one();
        held
    }

    /// Whether the configuration and the state of its target still send
    /// its client there.
    fn holds(&self, name: &str, snap: &Snapshot) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let others = || {
            let up = snap.upstreams.get(&self.up.id);
            up.is_some_and(|u| u.balancer.any_available(&Tried::open_ended()))
        };
        if !lock(&self.aim).attempt.is_healthy() && others() {
            return false;
        }
        self.agrees(name, snap)
    }

    /// Whether the configuration still sends its client there.
    fn agrees(&self, name: &str, snap: &Snapshot) -> bool {
        if self.generation.load(Ordering::Relaxed) == snap.generation {
            return true;
        }
        let Some(route) = snap.listeners.get(name).and_then(|t| t.udp.as_ref()) else {
            return false;
        };
        let up = snap.upstreams.get(&route.upstream);
        let other = up.and_then(|u| snap.upstreams.get(u.fallback.as_ref()?));
        let aim = lock(&self.aim);
        let there = |u: &Arc<UpstreamRt>| {
            let mut all = u.balancer.endpoints().iter();
            u.id == self.up.id && all.any(|e| e.address == aim.attempt.address)
        };
        let ip = self.place.0.ip();
        if route.id != self.route.id
            || !(up.is_some_and(there) || other.is_some_and(there))
            || snap.blocklist.as_ref().is_some_and(|b| b.refuses(ip))
        {
            return false;
        }
        self.idle.store(millis(route.idle), Ordering::Relaxed);
        self.generation.store(snap.generation, Ordering::Relaxed);
        true
    }

    /// Passes a datagram of the client on. Whether it is the first after an
    /// answer.
    fn forward(&self, data: &[u8], now: u64, counters: &Counters) -> bool {
        self.last.store(now, Ordering::Relaxed);
        self.heard.store(now, Ordering::Relaxed);
        let mut talks = false;
        match self.stage.load(Ordering::Relaxed) {
            ASKED => {
                lock(&self.aim).unheard = None;
                let since = now.saturating_sub(self.aimed.load(Ordering::Relaxed));
                if since > millis(SILENT) && self.route.answers.load(Ordering::Relaxed) {
                    self.leave(data, UNHEARD);
                    return false;
                }
            }
            ANSWERED => {
                self.stage.store(TALKS, Ordering::Relaxed);
                talks = true;
            }
            _ => {}
        }
        match SockRef::from(&self.line.load().socket).send(data) {
            Ok(_) => {}
            Err(e) if nobody_there(&e) => self.leave(data, REFUSED),
            Err(e) => {
                counters.dropped.inc();
                tracing::trace!(route = %self.route.id, error = %e, "datagram not passed on");
            }
        }
        talks
    }

    /// Its target has not taken `data`: another one gets it.
    fn leave(&self, data: &[u8], why: u8) {
        lock(&self.aim).keep(data);
        self.leaves.store(why, Ordering::Release);
        self.woken.notify_one();
    }

    /// Goes to another target. `false`: there is none, or the client has had
    /// an answer from the old one and begins anew.
    fn move_on(&self, shard: &Shard, why: u8) -> bool {
        // The targets there are now, not those from when it began.
        let snap = shard.plane.snapshot.load();
        let now = (snap.upstreams.get(&self.up.id)).filter(|_| self.agrees(&shard.name, &snap));
        let mut aim_ = lock(&self.aim);
        let Aim {
            up,
            attempt,
            tried,
            moves,
            unheard,
        } = &mut *aim_;
        // (A client can keep silent about answers, or send what has none.)
        if why == REFUSED {
            attempt.report(false);
            (self.up.metrics).upstream_error(&self.up.id, UpstreamError::Connect);
        }
        tracing::debug!(route = %self.route.id, target = %attempt.address, "nobody answers there");
        if self.stage.load(Ordering::Relaxed) != ASKED || *moves == Tried::MOST {
            return false;
        }
        let Some(now) = now else {
            return false;
        };
        *moves += 1;
        if Arc::ptr_eq(up, now) {
            tried.push(attempt);
        } else {
            *tried = now.balancer.tried(&attempt.address);
            *up = now.clone();
        }
        let ip = self.place.0.ip().to_canonical();
        let Some((line, new)) = aim(up, ip, tried, &shard.plane.udp) else {
            shard.count(&self.route.id, "no_target");
            return false;
        };
        *attempt = new;
        if let Some(d) = unheard {
            let _ = SockRef::from(&line.socket).send(d);
        }
        self.line.store(Arc::new(line));
        self.aimed.store(shard.now(), Ordering::Relaxed);
        true
    }

    /// Sends the answers that are there back to the client.
    fn pass_back(&self, line: &Line, shard: &Shard) -> Back {
        // (A client that only listens would never be asked again.)
        if !self.agrees(&shard.name, &shard.plane.snapshot.load()) {
            return Back::Over;
        }
        BUFFER.with_borrow_mut(|buf| {
            for _ in 0..BURST {
                let n = match line.receive(buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Back::Done,
                    Err(e) if nobody_there(&e) => return Back::Refused,
                    Err(e) => return Back::Failed(e),
                };
                self.last.store(shard.now(), Ordering::Relaxed);
                if self.stage.load(Ordering::Relaxed) == ASKED {
                    self.stage.store(ANSWERED, Ordering::Relaxed);
                    self.route.answers.store(true, Ordering::Relaxed);
                    let mut aim = lock(&self.aim);
                    aim.unheard = None;
                    aim.attempt.connected();
                    aim.attempt.report(true);
                }
                match shard.front.send(&self.place, &buf[..n]) {
                    Ok(()) => drop(shard.counters.sent.inc()),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        return Back::Held(buf[..n].to_vec());
                    }
                    Err(e) => shard.lost(&e),
                }
            }
            Back::More
        })
    }

    /// When it ends if nothing comes, on the shard's clock.
    fn due(&self, shard: &Shard) -> u64 {
        let idle = self.idle.load(Ordering::Relaxed);
        let quiet = if shard.draining.load(Ordering::Acquire) {
            idle.min(millis(DRAINING))
        } else if self.stage.load(Ordering::Relaxed) == TALKS {
            idle
        } else {
            idle.min(millis(FRESH))
        };
        self.last.load(Ordering::Relaxed).saturating_add(quiet)
    }

    async fn run(self: Arc<Self>, shard: Arc<Shard>, _tracked: crate::server::ConnGuard) {
        let at = |ms: u64| shard.started + Duration::from_millis(ms);
        let timer = tokio::time::sleep_until(at(self.due(&shard)));
        tokio::pin!(timer);
        loop {
            let line = self.line.load_full();
            tokio::select! {
                biased;
                () = self.woken.notified() => {
                    let why = self.leaves.swap(0, Ordering::AcqRel);
                    if self.closed.load(Ordering::Acquire)
                        || (why != 0 && !self.move_on(&shard, why))
                    {
                        break;
                    }
                }
                ready = line.ready() => {
                    if ready.is_err() {
                        break;
                    }
                    match self.pass_back(&line, &shard) {
                        Back::Done => {}
                        Back::More => tokio::task::yield_now().await,
                        Back::Held(data) => shard.send_later(&self.place, &data).await,
                        Back::Refused if self.move_on(&shard, REFUSED) => {}
                        Back::Refused | Back::Over => break,
                        Back::Failed(e) => {
                            tracing::debug!(route = %self.route.id, error = %e, "udp session ended");
                            break;
                        }
                    }
                    continue;
                }
                () = &mut timer => {}
            }
            let due = self.due(&shard);
            if due <= shard.now() {
                break;
            }
            timer.as_mut().reset(at(due));
        }
        self.close();
        shard.forget(&self);
    }
}

impl Aim {
    fn keep(&mut self, data: &[u8]) {
        self.unheard = (data.len() <= KEPT).then(|| data.into());
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl Shard {
    fn now(&self) -> u64 {
        millis(self.started.elapsed())
    }

    fn count(&self, route: &str, outcome: &'static str) {
        self.plane.metrics.udp_session(&self.name, route, outcome);
    }

    fn lost(&self, e: &io::Error) {
        self.counters.dropped.inc();
        tracing::trace!(listener = %self.name, error = %e, "answer not sent");
    }

    /// Sends when the socket has room again.
    async fn send_later(&self, place: &Place, data: &[u8]) {
        let send = || self.front.send(place, data);
        match self.front.socket.async_io(Interest::WRITABLE, send).await {
            Ok(()) => drop(self.counters.sent.inc()),
            Err(e) => self.lost(&e),
        }
    }

    /// A datagram of a client.
    fn incoming(self: &Arc<Self>, data: &[u8], place: Place) {
        self.counters.received.inc();
        // Port 0 cannot be answered.
        if place.0.port() == 0 {
            self.counters.dropped.inc();
            return;
        }
        let now = self.now();
        let snap = self.plane.snapshot.load();
        let known = lock(&self.table).sessions.get(&place).cloned();
        if let Some(s) = known {
            if s.holds(&self.name, &snap) {
                if s.forward(data, now, &self.counters) {
                    lock(&self.table).talks(&s);
                }
                return;
            }
            self.end(&s);
        }
        if self.draining.load(Ordering::Acquire) || !self.begin(data, place, now, &snap) {
            self.counters.dropped.inc();
        }
    }

    /// A session for a client that has none.
    fn begin(self: &Arc<Self>, data: &[u8], place: Place, now: u64, snap: &Snapshot) -> bool {
        let route = snap.listeners.get(&self.name).and_then(|t| t.udp.clone());
        let Some(route) = route else {
            self.count("none", "no_route");
            return false;
        };
        let ip = place.0.ip().to_canonical();
        let from = SocketAddr::new(ip, place.0.port());
        if snap.blocklist.as_ref().is_some_and(|b| b.refuses(ip)) {
            self.count(&route.id, "blocked");
            return false;
        }
        let Some(mut up) = snap.upstreams.get(&route.upstream) else {
            return false;
        };
        let mut tried = Tried::open_ended();
        if !up.balancer.any_available(&tried)
            && let Some(fb) = up.fallback.as_ref().and_then(|f| snap.upstreams.get(f))
        {
            up = fb;
        }
        // An answer to one of them could be answered in turn, for ever: also
        // by way of another route.
        let target_of = snap.udp_targets.get(&from);
        if self.plane.udp.is_own(from, self.front.asked(&place)) || target_of.is_some() {
            self.count(&route.id, "loop");
            if self.told.again(now) {
                let target_of = target_of.map(tracing::field::display);
                tracing::warn!(listener = %self.name, route = %route.id, %from, target_of,
                    "a datagram came from this gateway or from a target of a UDP route: not passed on, as it could go round for ever");
            }
            return false;
        }
        let Some(held) = self.admit(ip, up, snap) else {
            self.count(&route.id, "overloaded");
            return false;
        };
        let Some((line, attempt)) = aim(up, ip, &mut tried, &self.plane.udp) else {
            self.count(&route.id, "no_target");
            return false;
        };
        let s = Arc::new(Session {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            place,
            up: up.clone(),
            line: ArcSwap::from_pointee(line),
            aim: Mutex::new(Aim {
                up: up.clone(),
                attempt,
                tried,
                moves: 0,
                unheard: None,
            }),
            held: Mutex::new(Some(held)),
            stage: AtomicU8::new(ASKED),
            last: AtomicU64::new(now),
            heard: AtomicU64::new(now),
            aimed: AtomicU64::new(now),
            generation: AtomicU64::new(snap.generation),
            idle: AtomicU64::new(millis(route.idle)),
            closed: AtomicBool::new(false),
            leaves: AtomicU8::new(0),
            woken: Notify::new(),
            route,
        });
        self.count(&s.route.id, "forwarded");
        self.counters.open.inc();
        lock(&self.table).insert(&s);
        s.forward(data, now, &self.counters);
        lock(&s.aim).keep(data);
        tokio::spawn(s.run(self.clone(), self.plane.tracker.enter()));
        true
    }

    /// The places of a new session; at a limit, those of another that goes.
    fn admit(&self, ip: IpAddr, up: &UpstreamRt, snap: &Snapshot) -> Option<Held> {
        let mut met = Vec::new();
        let mut left = None;
        let full = loop {
            match self.places(ip, up, snap, &mut left) {
                Ok(held) => return Some(held),
                // One session is ended for each limit, not one after another.
                Err(full) if met.contains(&full) => break full,
                Err(full) => met.push(full),
            }
            let full = met[met.len() - 1];
            let Some(gone) = self.make_room(full, ip) else {
                break full;
            };
            // Its places among all are the new one's: given back, a
            // connection could take them, and no UDP client would get any
            // while there are many of those. Not while UDP has more than its
            // share, after the limit was lowered: those are for connections.
            let share = self.plane.connections.modest_share();
            if share.is_none_or(|most| self.plane.udp.open.count() <= most) {
                left = left.or(gone.map(|held| held.shared));
            }
        };
        match full {
            Full::Client => self.plane.metrics.client_limited("connections"),
            Full::Upstream => up.metrics.overloaded("upstream_connections"),
            Full::Here | Full::Everywhere => {}
        }
        None
    }

    /// Ends the session that goes first where `full` was met. Its places,
    /// if it still had them; `None` when there is no such session.
    fn make_room(&self, full: Full, ip: IpAddr) -> Option<Option<Held>> {
        let mut shards = self.plane.udp.shards();
        let mut client = None;
        let mut least = ACTIVE;
        match full {
            Full::Client => client = Some(crate::limits::client_key(ip)),
            Full::Here | Full::Upstream => shards.retain(|s| s.is_of(self)),
            Full::Everywhere => {
                let most = shards.iter().max_by_key(|s| s.slots.count()).cloned()?;
                // (One that has fewer comes to its share.)
                if most.slots.count() > self.slots.count() + 1 {
                    least = Duration::ZERO;
                }
                shards.retain(|s| s.is_of(&most));
            }
        }
        // This socket's own first: its worker has them at hand.
        shards.sort_by_key(|s| !std::ptr::eq(&**s, self));
        [Goes::Fresh, Goes::Quiet(least)]
            .into_iter()
            .find_map(|goes| {
                shards.iter().find_map(|shard| {
                    let first = lock(&shard.table).first(goes, client, shard.now())?;
                    shard.count(&first.route.id, "replaced");
                    Some(shard.end(&first))
                })
            })
    }

    /// Whether both are sockets of one listener.
    fn is_of(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.slots, &other.slots)
    }

    /// `left`: places among all that another session had.
    fn places(
        &self,
        ip: IpAddr,
        up: &UpstreamRt,
        snap: &Snapshot,
        left: &mut Option<[Permit; 2]>,
    ) -> Result<Held, Full> {
        let (all, connections) = (&self.plane.udp, &self.plane.connections);
        let limit = snap.limits.max_connections_per_client;
        let client = all.clients.acquire(ip, limit).map_err(|_| Full::Client)?;
        let here = self.slots.try_enter().ok_or(Full::Here)?;
        let upstream = match &up.gate {
            None => None,
            Some(g) => Some(g.try_enter().ok_or(Full::Upstream)?),
        };
        let shared = match left.take() {
            Some(shared) => shared,
            None => [
                all.open.try_enter().ok_or(Full::Everywhere)?,
                (connections.try_enter_modestly()).ok_or(Full::Everywhere)?,
            ],
        };
        Ok(Held {
            _client: client,
            _here: here,
            _upstream: upstream,
            shared,
        })
    }

    /// The places it had, if it was not ended already.
    fn end(&self, s: &Session) -> Option<Held> {
        let held = s.close();
        self.forget(s);
        held
    }

    fn forget(&self, s: &Session) {
        let mut table = lock(&self.table);
        if table.remove(s) {
            self.counters.open.dec();
            if table.sessions.is_empty() {
                self.empty.notify_one();
            }
        }
    }

    fn each(&self, f: impl Fn(&Session)) {
        let all: Vec<_> = lock(&self.table).sessions.values().cloned().collect();
        all.iter().for_each(|s| f(s));
    }
}

/// Reads a listener's socket until it stops or, when the gateway does,
/// until its sessions are over.
async fn receive(shard: Arc<Shard>, mut stop: watch::Receiver<bool>) {
    let mut draining = shard.plane.draining.clone();
    let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo);
    let mut told: Option<Instant> = None;
    let mut over = *draining.borrow();
    loop {
        if over && lock(&shard.table).sessions.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            r = draining.changed(), if !over => {
                if r.is_err() {
                    break;
                }
                over = true;
                shard.draining.store(true, Ordering::Release);
                shard.each(|s| s.woken.notify_one());
                continue;
            }
            () = shard.empty.notified(), if over => continue,
            _ = shard.front.socket.readable() => {}
        }
        match read_burst(&shard, &mut control) {
            Ok(true) => tokio::task::yield_now().await,
            Ok(false) => {}
            Err(e) => {
                if told.is_none_or(|t| t.elapsed() > TELL_AGAIN) {
                    told = Some(Instant::now());
                    tracing::warn!(listener = %shard.name, error = %e, "reading datagrams failed");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    shard.each(|s| drop(s.close()));
    tracing::debug!(listener = %shard.name, "stopped reading datagrams");
}

/// Whether there may be more.
fn read_burst(shard: &Arc<Shard>, control: &mut [u8]) -> io::Result<bool> {
    BUFFER.with_borrow_mut(|buf| {
        for _ in 0..BURST {
            match shard.front.receive(buf, control) {
                Ok((n, place)) => shard.incoming(&buf[..n], place),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers leave from the address that was asked, also when the
    /// listener is on all of them.
    #[tokio::test]
    async fn answers_come_from_the_address_that_was_asked() {
        for (listen, ask) in [
            ("0.0.0.0:0", "127.0.0.1"),
            ("[::]:0", "::1"),
            ("[::]:0", "127.0.0.1"),
            ("127.0.0.1:0", "127.0.0.1"),
        ] {
            let Some(s) = bind(listen.parse().unwrap(), 1)
                .ok()
                .and_then(|mut s| s.pop())
            else {
                assert!(listen.starts_with("[::"), "{listen}");
                continue;
            };
            let shared = Arc::default();
            let front = Front::new(s, &shared).unwrap();
            let ask = SocketAddr::new(ask.parse().unwrap(), front.local.port());
            let client = std::net::UdpSocket::bind((ask.ip(), 0)).unwrap();
            // Connected: it takes answers from there alone.
            client.connect(ask).unwrap();
            client.send(b"ask").unwrap();
            let mut buf = [0; 64];
            let mut control = nix::cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo);
            let (n, place) = loop {
                front.socket.readable().await.unwrap();
                match front.receive(&mut buf, &mut control) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    r => break r.unwrap(),
                }
            };
            assert_eq!(&buf[..n], b"ask");
            let from = SocketAddr::new(place.0.ip().to_canonical(), place.0.port());
            assert_eq!(from, client.local_addr().unwrap());
            let any = front.local.ip().is_unspecified();
            let to = place.1.map(|ip| ip.to_canonical());
            assert_eq!(to, any.then_some(ask.ip()), "{listen}");
            assert_eq!(front.asked(&place), ask.ip());
            assert!(shared.is_own(ask, ask.ip()));
            assert!(!shared.is_own(from, ask.ip()));
            let elsewhere = SocketAddr::new([192, 0, 2, 1].into(), ask.port());
            assert!(!shared.is_own(elsewhere, ask.ip()));
            front.send(&place, b"answer").unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let n = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"answer", "{listen}");
            drop(front);
            assert!(!shared.is_own(ask, ask.ip()));
        }
    }

    /// An address in use is an error, also one a gateway has sockets on.
    #[tokio::test]
    async fn an_address_is_not_shared_with_another_program() {
        let own = bind("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let address = own[0].local_addr().unwrap();
        let expected = if cfg!(target_os = "linux") { 4 } else { 1 };
        assert_eq!(own.len(), expected);
        let e = bind(address, 4).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AddrInUse);
    }
}
