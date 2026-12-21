//! Ports for a listener that something else binds a moment later (the
//! gateway binary), and ports that must stay closed.
//!
//! Binding port 0 and letting go is not enough for either: the kernel
//! hands the same port to the next one who asks, another test's listener
//! or the source of an outgoing connection, and the gateway then cannot
//! start. So these come from below the range the kernel gives out by
//! itself (32768 and up on Linux, 49152 and up on macOS).
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU32, Ordering};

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
        // Free on every address: some tests bind 0.0.0.0.
        if TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
            && TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        {
            return SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        }
    }
    panic!("no free port between {FIRST} and {}", FIRST + COUNT);
}
