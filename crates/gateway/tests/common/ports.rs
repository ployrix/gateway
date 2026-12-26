//! Ports for a listener that something else binds a moment later (the
//! gateway binary), and ports that must stay closed.
//!
//! Binding port 0 and letting go is not enough for either: the kernel
//! hands the same port to the next one who asks, another test's listener
//! or the source of an outgoing connection, and the gateway then cannot
//! start. So these come from below the range the kernel gives out by
//! itself (32768 and up on Linux, 49152 and up on macOS).
#![allow(dead_code)]

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const FIRST: u32 = 10_000;
const COUNT: u32 = 20_000;

/// A port of 127.0.0.1 that nobody uses and nobody is given by chance.
pub fn free_port() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Test processes that run side by side start 20 ports apart.
    let start = std::process::id().wrapping_mul(20);
    for _ in 0..COUNT {
        let n = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = u16::try_from(FIRST + n % COUNT).expect("below 30000");
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        // Asked, not bound. On macOS a new socket can be inherited by a
        // program that another test starts at this moment, and that one
        // would go on listening here: who waits for the port is connected,
        // is served by nobody, and is cut off when that program ends.
        // (A listener on 0.0.0.0 answers as well: some tests bind that.)
        let asked = TcpStream::connect_timeout(&at, Duration::from_secs(1));
        if asked.is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused) {
            return at;
        }
    }
    panic!("no free port between {FIRST} and {}", FIRST + COUNT);
}
