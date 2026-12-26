//! Messages that every request can bring about.
//!
//! An application that is down fails each of its visitors for the same
//! reason. With a line for each of them, one site would fill the log and
//! push out what the gateway has to say about the others.

use crate::clock::coarse_ms;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const MINUTE_MS: u64 = 60_000;

/// How many of a minute are said if nothing else is asked for.
const MOST: u64 = 10;

/// Says the first few of a minute and counts the rest.
#[derive(Debug)]
pub(crate) struct Seldom {
    /// How many of a minute are said.
    most: u64,
    /// When this minute is over.
    until: AtomicU64,
    /// Those of this minute, said or not.
    times: AtomicU64,
}

impl Default for Seldom {
    fn default() -> Self {
        Self::new(MOST)
    }
}

impl Seldom {
    pub(crate) const fn new(most: u64) -> Self {
        Self {
            most,
            until: AtomicU64::new(0),
            times: AtomicU64::new(0),
        }
    }

    /// Has `message` written if it is one of the first. It is given how many
    /// were left out since the last one, if any were.
    pub(crate) fn say(&self, message: impl FnOnce(Option<u64>)) {
        if let Some(left_out) = self.is_one_of_the_first(coarse_ms()) {
            message((left_out > 0).then_some(left_out));
        }
    }

    fn is_one_of_the_first(&self, now: u64) -> Option<u64> {
        let until = self.until.load(Relaxed);
        let next = now + MINUTE_MS;
        if now >= until
            && (self.until)
                .compare_exchange(until, next, Relaxed, Relaxed)
                .is_ok()
        {
            let before = self.times.swap(1, Relaxed);
            return Some(before.saturating_sub(self.most));
        }
        (self.times.fetch_add(1, Relaxed) < self.most).then_some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_are_said_and_the_rest_are_counted() {
        let seldom = Seldom::new(3);
        let ask = |now| seldom.is_one_of_the_first(now);
        let said: Vec<_> = (0..10).map(|i| ask(1_000 + i)).collect();
        assert_eq!(said[..3], [Some(0); 3]);
        assert_eq!(said[3..], [None; 7]);
        // The next minute begins with how many there were.
        assert_eq!(ask(61_000), Some(7));
        assert_eq!(ask(61_001), Some(0));
        // None was left out in this one.
        assert_eq!(ask(200_000), Some(0));
        let mut given = Vec::new();
        for _ in 0..3 {
            Seldom::new(1).say(|left_out| given.push(left_out));
        }
        assert_eq!(given, [None; 3]);
    }
}
