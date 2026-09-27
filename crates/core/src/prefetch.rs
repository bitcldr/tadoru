//! When a cached answer is refreshed before it expires (`06-advanced-cache/02-prefetch.md`).
//!
//! In `core`, because `config` builds the rule and `pipeline` and `cache` read it, and neither of
//! those two may depend on `config`.

use std::num::NonZeroU8;
use std::time::Duration;

use dns_proto::Ttl;

/// When a hit makes a cached answer due for a refresh.
///
/// The settings hold `Option<Prefetch>`, and `None` is off. A share of zero is then not a value of
/// this type, so no caller tests for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefetch {
    /// The share of the stored time to live left where a hit makes the entry due, in percent.
    /// 1 to 50: past half, a name is refreshed more often than it expires.
    percent: NonZeroU8,
    /// The shortest stored time to live an entry needs to be refreshed at all. It bounds the rate:
    /// one refresh per life, and a life is at least this long.
    minimum: Ttl,
}

impl Prefetch {
    /// The highest share, in percent.
    pub const MOST_PERCENT: u8 = 50;

    /// The rule, or `None` for a share of zero, which is off. A share past
    /// [`Prefetch::MOST_PERCENT`] is held to it.
    pub fn new(percent: u8, minimum: Ttl) -> Option<Self> {
        let percent = NonZeroU8::new(percent.min(Self::MOST_PERCENT))?;
        Some(Self { percent, minimum })
    }

    /// The share, in percent.
    pub fn percent(self) -> u8 {
        self.percent.get()
    }

    /// The shortest stored time to live an entry needs.
    pub fn minimum(self) -> Ttl {
        self.minimum
    }

    /// Whether an entry stored for `stored` is refreshed at all. The stored time to live is the one
    /// after the clamps, because that is how long the entry lives.
    pub fn eligible(self, stored: Ttl) -> bool {
        stored >= self.minimum
    }

    /// Whether an entry stored for `stored`, with `left` to go, is due for a refresh.
    ///
    /// On milliseconds, not on the whole seconds a client is told. The time to live a client reads
    /// is rounded down, so a test on seconds starts the window of a 10 second entry up to a second
    /// early, which is a tenth of its life.
    pub fn due(self, stored: Ttl, left: Duration) -> bool {
        let stored_ms = u128::from(stored.seconds()) * 1_000;
        self.eligible(stored)
            && left.as_millis() * 100 <= stored_ms * u128::from(self.percent.get())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).unwrap()
    }

    #[test]
    fn zero_is_off_and_a_large_share_is_held_to_half() {
        assert_eq!(Prefetch::new(0, ttl(10)), None);
        assert_eq!(Prefetch::new(90, ttl(10)).unwrap().percent(), 50);
    }

    /// An entry of 300 seconds comes due at 270 seconds, and not a millisecond before.
    #[test]
    fn the_share_is_read_on_milliseconds() {
        let rule = Prefetch::new(10, ttl(10)).unwrap();
        assert!(!rule.due(ttl(300), Duration::from_millis(30_001)));
        assert!(rule.due(ttl(300), Duration::from_millis(30_000)));
        assert!(rule.due(ttl(300), Duration::ZERO));
        // A 10 second entry: due in its last second, measured in milliseconds.
        assert!(!rule.due(ttl(10), Duration::from_millis(1_001)));
        assert!(rule.due(ttl(10), Duration::from_millis(1_000)));
    }

    #[test]
    fn a_short_life_is_never_due() {
        let rule = Prefetch::new(10, ttl(10)).unwrap();
        assert!(!rule.eligible(ttl(9)));
        assert!(!rule.due(ttl(9), Duration::ZERO));
    }
}
