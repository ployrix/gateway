//! The time where milliseconds do.
//!
//! Reading the clock exactly makes the processor finish all it has begun
//! first, and a request asked for it nine times. For deadlines of seconds
//! and the `Date` header, what the kernel noted at its last tick (at most
//! 10 ms ago) is as good, and is there to be read.

use std::time::Duration;

#[cfg(target_os = "linux")]
fn read(clock: nix::time::ClockId, exact: impl FnOnce() -> Duration) -> Duration {
    nix::time::clock_gettime(clock).map_or_else(|_| exact(), Duration::from)
}

/// Milliseconds since some moment well before the first call. Never goes
/// back.
pub(crate) fn coarse_ms() -> u64 {
    fn exact() -> Duration {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        const BEFORE: Duration = Duration::from_secs(3600);
        BEFORE + START.get_or_init(std::time::Instant::now).elapsed()
    }
    #[cfg(target_os = "linux")]
    let now = read(nix::time::ClockId::CLOCK_MONOTONIC_COARSE, exact);
    #[cfg(not(target_os = "linux"))]
    let now = exact();
    u64::try_from(now.as_millis()).unwrap_or(u64::MAX)
}

/// Seconds since 1970.
pub(crate) fn coarse_unix_secs() -> u64 {
    fn exact() -> Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    let now = read(nix::time::ClockId::CLOCK_REALTIME_COARSE, exact);
    #[cfg(not(target_os = "linux"))]
    let now = exact();
    now.as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_keeps_up_with_the_exact_clocks() {
        let (ms, began) = (coarse_ms(), std::time::Instant::now());
        let mut last = ms;
        while began.elapsed() < Duration::from_millis(120) {
            let now = coarse_ms();
            assert!(now >= last, "{now} after {last}");
            last = now;
        }
        let passed = last - ms;
        assert!((90..=1_000).contains(&passed), "{passed} ms");

        let exact = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let coarse = coarse_unix_secs();
        assert!(
            (exact - 1..=exact + 1).contains(&coarse),
            "{coarse} {exact}"
        );
    }
}
