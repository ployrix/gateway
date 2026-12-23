//! Ceiling prototype, for measurement only: an HTTP/1.1 forwarder on a bare
//! Mio loop, one thread, with the gateway's own request and response
//! parsers and nothing else of the gateway (no routing, limits, logging,
//! timeouts or TLS). It answers one question: how much user CPU a request
//! costs when only the event loop and the parsers are left, which bounds
//! what a native engine inside the gateway could reach.
//!
//! Usage: `h1-ceiling <listen addr> <upstream addr> [tokio]`
//!
//! With `tokio` the same exchange runs as one task per client connection
//! on a single-threaded Tokio runtime instead: the difference between the
//! two is what the runtime costs, apart from everything else.
#![forbid(unsafe_code)]

use bytes::BytesMut;
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token};
use ployrix_gateway::http1_server::{Framing, encode_head, parse_simple};
use ployrix_gateway::http1_upstream::{Decoded, Decoder, encode_request, parse_response};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

const LISTENER: Token = Token(usize::MAX);
const READ_CHUNK: usize = 4096;
const MAX_HEAD: usize = 64 * 1024;

/// One side's socket with its bytes in and out.
struct Side {
    stream: TcpStream,
    rbuf: BytesMut,
    wbuf: Vec<u8>,
    sent: usize,
}

impl Side {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            rbuf: BytesMut::new(),
            wbuf: Vec::new(),
            sent: 0,
        }
    }

    /// Reads what is there. `Ok(false)`: the peer closed.
    fn fill(&mut self) -> std::io::Result<bool> {
        loop {
            self.rbuf.reserve(READ_CHUNK);
            let had = self.rbuf.len();
            self.rbuf.resize(had + READ_CHUNK, 0);
            match self.stream.read(&mut self.rbuf[had..]) {
                Ok(0) => {
                    self.rbuf.truncate(had);
                    return Ok(false);
                }
                Ok(n) => {
                    self.rbuf.truncate(had + n);
                    // A short read emptied the socket (as Tokio assumes).
                    if n < READ_CHUNK {
                        return Ok(true);
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::NotConnected) => {
                    self.rbuf.truncate(had);
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => self.rbuf.truncate(had),
                Err(e) => {
                    self.rbuf.truncate(had);
                    return Err(e);
                }
            }
        }
    }

    /// Writes what is waiting. `Ok(true)`: all of it went.
    fn flush(&mut self) -> std::io::Result<bool> {
        while self.sent < self.wbuf.len() {
            match self.stream.write(&self.wbuf[self.sent..]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => self.sent += n,
                // Not connected yet: sent when the socket turns writable.
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::NotConnected) => {
                    return Ok(false);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.wbuf.clear();
        self.sent = 0;
        Ok(true)
    }
}

struct Client {
    side: Side,
    /// The upstream connection answering this client's request.
    up: Option<usize>,
    head_request: bool,
    close: bool,
}

struct Upstream {
    side: Side,
    client: Option<usize>,
    /// The body being relayed, once the head has come.
    body: Option<(Decoder, Framing)>,
    keep: bool,
}

/// A table of connections with reused places.
struct Slab<T> {
    items: Vec<Option<T>>,
    free: Vec<usize>,
}

impl<T> Slab<T> {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            free: Vec::new(),
        }
    }
    /// The place the next insert takes.
    fn next(&self) -> usize {
        self.free.last().copied().unwrap_or(self.items.len())
    }
    fn insert(&mut self, item: T) -> usize {
        if let Some(at) = self.free.pop() {
            self.items[at] = Some(item);
            at
        } else {
            self.items.push(Some(item));
            self.items.len() - 1
        }
    }
    fn get(&mut self, at: usize) -> Option<&mut T> {
        self.items.get_mut(at).and_then(Option::as_mut)
    }
    fn remove(&mut self, at: usize) -> Option<T> {
        let item = self.items.get_mut(at).and_then(Option::take);
        if item.is_some() {
            self.free.push(at);
        }
        item
    }
}

struct Engine {
    poll: Poll,
    upstream: SocketAddr,
    clients: Slab<Client>,
    ups: Slab<Upstream>,
    /// Idle upstream connections, last used first.
    idle: Vec<usize>,
}

const fn client_token(at: usize) -> Token {
    Token(at * 2)
}
const fn up_token(at: usize) -> Token {
    Token(at * 2 + 1)
}

impl Engine {
    fn drop_client(&mut self, at: usize) {
        if let Some(mut c) = self.clients.remove(at) {
            let _ = self.poll.registry().deregister(&mut c.side.stream);
            if let Some(u) = c.up {
                self.drop_up(u, false);
            }
        }
    }

    fn drop_up(&mut self, at: usize, with_client: bool) {
        if let Some(mut u) = self.ups.remove(at) {
            let _ = self.poll.registry().deregister(&mut u.side.stream);
            self.idle.retain(|i| *i != at);
            if with_client && let Some(c) = u.client {
                if let Some(cl) = self.clients.get(c) {
                    cl.up = None;
                }
                self.drop_client(c);
            }
        }
    }

    fn take_up(&mut self) -> std::io::Result<usize> {
        if let Some(at) = self.idle.pop() {
            return Ok(at);
        }
        let mut stream = TcpStream::connect(self.upstream)?;
        let _ = stream.set_nodelay(true);
        self.poll.registry().register(
            &mut stream,
            up_token(self.ups.next()),
            Interest::READABLE | Interest::WRITABLE,
        )?;
        Ok(self.ups.insert(Upstream {
            side: Side::new(stream),
            client: None,
            body: None,
            keep: true,
        }))
    }

    /// Takes the next request of a client that is not waiting for an
    /// answer and sends it upstream.
    fn start(&mut self, at: usize) -> std::io::Result<()> {
        let Some(c) = self.clients.get(at) else {
            return Ok(());
        };
        if c.up.is_some() || c.side.rbuf.is_empty() {
            return Ok(());
        }
        let Some((req, _)) = parse_simple(&mut c.side.rbuf, 100) else {
            if c.side.rbuf.len() > MAX_HEAD || c.side.rbuf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Err(ErrorKind::InvalidData.into());
            }
            return Ok(());
        };
        let head_request = req.method() == http::Method::HEAD;
        let u = self.take_up()?;
        let Some(c) = self.clients.get(at) else {
            return Ok(());
        };
        c.up = Some(u);
        c.head_request = head_request;
        let Some(up) = self.ups.get(u) else {
            return Ok(());
        };
        up.client = Some(at);
        encode_request(&mut up.side.wbuf, &req);
        up.side.flush()?;
        Ok(())
    }

    /// Moves what the upstream has sent on to its client.
    fn relay(&mut self, u: usize) -> std::io::Result<()> {
        let Some(up) = self.ups.get(u) else {
            return Ok(());
        };
        let Some(c) = up.client else {
            // Bytes or a close on an idle connection: it is not kept.
            return Err(ErrorKind::ConnectionAborted.into());
        };
        let open = up.side.fill()?;
        let Some(cl) = self.clients.get(c) else {
            return Err(ErrorKind::ConnectionAborted.into());
        };
        let invalid = |_| std::io::Error::from(ErrorKind::InvalidData);
        if up.body.is_none() {
            let Some(head) = parse_response(&mut up.side.rbuf, cl.head_request).map_err(invalid)?
            else {
                return if open {
                    Ok(())
                } else {
                    Err(ErrorKind::UnexpectedEof.into())
                };
            };
            let (parts, ()) = head.response.into_parts();
            let (framing, keep) = encode_head(
                &mut cl.side.wbuf,
                &parts,
                cl.head_request,
                head.body.remaining(),
                false,
            );
            cl.close = !keep;
            up.keep = head.keep;
            up.body = Some((head.body, framing));
        }
        let mut done = false;
        if let Some((decoder, framing)) = up.body.as_mut() {
            loop {
                match decoder.decode(&mut up.side.rbuf).map_err(invalid)? {
                    Decoded::Data(piece) => {
                        if *framing == Framing::Chunked {
                            cl.side
                                .wbuf
                                .extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                            cl.side.wbuf.extend_from_slice(&piece);
                            cl.side.wbuf.extend_from_slice(b"\r\n");
                        } else if *framing != Framing::None {
                            cl.side.wbuf.extend_from_slice(&piece);
                        }
                    }
                    Decoded::End => {
                        if *framing == Framing::Chunked {
                            cl.side.wbuf.extend_from_slice(b"0\r\n\r\n");
                        }
                        done = true;
                        break;
                    }
                    Decoded::More => {
                        if !open {
                            decoder.end_of_stream().map_err(invalid)?;
                            done = true;
                        }
                        break;
                    }
                }
            }
        }
        cl.side.flush()?;
        if !done {
            return Ok(());
        }
        cl.up = None;
        let close = cl.close;
        up.body = None;
        up.client = None;
        if up.keep && open && up.side.rbuf.is_empty() {
            self.idle.push(u);
        } else {
            self.drop_up(u, false);
        }
        if close {
            // What is still to write goes first: closed once it has gone.
            if self
                .clients
                .get(c)
                .is_some_and(|cl| cl.side.wbuf.is_empty())
            {
                self.drop_client(c);
            }
            return Ok(());
        }
        // A request that came meanwhile.
        if let Err(_e) = self.start(c) {
            self.drop_client(c);
        }
        Ok(())
    }

    fn client_event(&mut self, at: usize, readable: bool, writable: bool) -> std::io::Result<()> {
        let Some(c) = self.clients.get(at) else {
            return Ok(());
        };
        if writable && !c.side.wbuf.is_empty() && c.side.flush()? && c.close && c.up.is_none() {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        if readable {
            if !c.side.fill()? {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.start(at)?;
        }
        Ok(())
    }

    fn up_event(&mut self, at: usize, readable: bool, writable: bool) -> std::io::Result<()> {
        if writable && let Some(u) = self.ups.get(at) {
            u.side.flush()?;
        }
        if readable {
            self.relay(at)?;
        }
        Ok(())
    }
}

/// The same exchange on Tokio: one task per client connection.
mod on_tokio {
    use super::{
        BytesMut, Decoded, ErrorKind, Framing, MAX_HEAD, READ_CHUNK, SocketAddr, encode_head,
        encode_request, parse_response, parse_simple,
    };
    use std::cell::RefCell;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    thread_local! {
        /// Idle upstream connections, last used first.
        static IDLE: RefCell<Vec<(TcpStream, BytesMut)>> = const { RefCell::new(Vec::new()) };
    }

    async fn fill(stream: &mut TcpStream, buf: &mut BytesMut) -> std::io::Result<()> {
        buf.reserve(READ_CHUNK);
        if stream.read_buf(buf).await? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    async fn client(mut stream: TcpStream, upstream: SocketAddr) -> std::io::Result<()> {
        let invalid = |_| std::io::Error::from(ErrorKind::InvalidData);
        let mut rbuf = BytesMut::new();
        let mut out = Vec::new();
        loop {
            let req = loop {
                if let Some((req, _)) = parse_simple(&mut rbuf, 100) {
                    break req;
                }
                if rbuf.len() > MAX_HEAD || rbuf.windows(4).any(|w| w == b"\r\n\r\n") {
                    return Err(ErrorKind::InvalidData.into());
                }
                fill(&mut stream, &mut rbuf).await?;
            };
            let head_request = req.method() == http::Method::HEAD;
            let idle = IDLE.with_borrow_mut(Vec::pop);
            let (mut up, mut ubuf) = match idle {
                Some(conn) => conn,
                None => {
                    let up = TcpStream::connect(upstream).await?;
                    let _ = up.set_nodelay(true);
                    (up, BytesMut::new())
                }
            };
            out.clear();
            encode_request(&mut out, &req);
            up.write_all(&out).await?;
            let head = loop {
                if let Some(head) = parse_response(&mut ubuf, head_request).map_err(invalid)? {
                    break head;
                }
                fill(&mut up, &mut ubuf).await?;
            };
            let (parts, ()) = head.response.into_parts();
            let mut decoder = head.body;
            out.clear();
            let (framing, keep) =
                encode_head(&mut out, &parts, head_request, decoder.remaining(), false);
            loop {
                match decoder.decode(&mut ubuf).map_err(invalid)? {
                    Decoded::Data(piece) => {
                        if framing == Framing::Chunked {
                            out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                            out.extend_from_slice(&piece);
                            out.extend_from_slice(b"\r\n");
                        } else if framing != Framing::None {
                            out.extend_from_slice(&piece);
                        }
                    }
                    Decoded::End => {
                        if framing == Framing::Chunked {
                            out.extend_from_slice(b"0\r\n\r\n");
                        }
                        break;
                    }
                    Decoded::More => {
                        stream.write_all(&out).await?;
                        out.clear();
                        fill(&mut up, &mut ubuf).await?;
                    }
                }
            }
            stream.write_all(&out).await?;
            if head.keep && ubuf.is_empty() {
                IDLE.with_borrow_mut(|idle| idle.push((up, ubuf)));
            }
            if !keep {
                return Ok(());
            }
        }
    }

    pub(super) fn run(listen: SocketAddr, upstream: SocketAddr) -> std::io::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        rt.block_on(async move {
            let listener = TcpListener::bind(listen).await?;
            loop {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let _ = client(stream, upstream).await;
                });
            }
        })
    }
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = || {
        std::io::Error::new(
            ErrorKind::InvalidInput,
            "usage: h1-ceiling <listen> <upstream>",
        )
    };
    let listen: SocketAddr = args.next().and_then(|a| a.parse().ok()).ok_or_else(usage)?;
    let upstream: SocketAddr = args.next().and_then(|a| a.parse().ok()).ok_or_else(usage)?;
    if args.next().as_deref() == Some("tokio") {
        return on_tokio::run(listen, upstream);
    }
    let mut listener = TcpListener::bind(listen)?;
    let poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER, Interest::READABLE)?;
    let mut engine = Engine {
        poll,
        upstream,
        clients: Slab::new(),
        ups: Slab::new(),
        idle: Vec::new(),
    };
    let mut events = Events::with_capacity(1024);
    loop {
        if let Err(e) = engine.poll.poll(&mut events, None) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for ev in &events {
            let token = ev.token();
            if token == LISTENER {
                loop {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nodelay(true);
                            let at = engine.clients.next();
                            engine.poll.registry().register(
                                &mut stream,
                                client_token(at),
                                Interest::READABLE | Interest::WRITABLE,
                            )?;
                            let got = engine.clients.insert(Client {
                                side: Side::new(stream),
                                up: None,
                                head_request: false,
                                close: false,
                            });
                            debug_assert_eq!(got, at);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                continue;
            }
            let (readable, writable) = (
                ev.is_readable() || ev.is_read_closed() || ev.is_error(),
                ev.is_writable(),
            );
            let at = token.0 / 2;
            if token.0 % 2 == 0 {
                if engine.client_event(at, readable, writable).is_err() {
                    engine.drop_client(at);
                }
            } else if engine.up_event(at, readable, writable).is_err() {
                engine.drop_up(at, true);
            }
        }
    }
}
