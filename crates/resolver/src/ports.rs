//! The source ports an operator keeps this server off (RFC 5452 section 9.2).
//!
//! Where nothing is excluded, the kernel picks the port of every query socket from its own
//! ephemeral range, which is the unpredictable port RFC 5452 asks for. Where something is, this
//! server picks the port itself, at random from what is left, and binds it. Asking the kernel and
//! refusing what it gives is a loop with no bound, and filtering its choice skews the
//! distribution. Picking from the allowed set does neither. See
//! `docs/05-recursive-resolver/04-case-randomization.md`.

use std::ops::RangeInclusive;

use rand::Rng;

/// The lowest port this server picks. The ports below are the ones RFC 5452 section 7.1 leaves
/// out, because they are not always available.
const LOWEST: u16 = 1024;

/// The fewest ports an exclusion may leave. Four times the socket budget of 1024, so a quarter of
/// the set is in use at most, and eight picks that all land on a busy port happen about once in
/// 65000 queries. The configuration reader refuses a list that leaves fewer.
pub const MIN_ALLOWED: u32 = 4096;

/// How many ports a query tries before its socket fails.
pub(crate) const TRIES: usize = 8;

/// The ports a query socket may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSet {
    allowed: Vec<RangeInclusive<u16>>,
    total: u32,
}

impl PortSet {
    /// The ports from 1024 up, less `excluded`, or `None` where nothing is excluded and the kernel
    /// picks.
    pub fn excluding(excluded: &[RangeInclusive<u16>]) -> Option<Self> {
        if excluded.is_empty() {
            return None;
        }
        let mut allowed: Vec<RangeInclusive<u16>> = Vec::new();
        let mut start = u32::from(LOWEST);
        let mut sorted = excluded.to_vec();
        sorted.sort_by_key(|range| *range.start());
        for range in sorted {
            let (low, high) = (u32::from(*range.start()), u32::from(*range.end()));
            if high < start {
                continue;
            }
            if low > start {
                allowed.push(port(start)..=port(low - 1));
            }
            start = start.max(high + 1);
        }
        if start <= u32::from(u16::MAX) {
            allowed.push(port(start)..=u16::MAX);
        }
        let total = allowed
            .iter()
            .map(|range| u32::from(*range.end()) - u32::from(*range.start()) + 1)
            .sum();
        Some(Self { allowed, total })
    }

    /// How many ports the set holds.
    pub const fn len(&self) -> u32 {
        self.total
    }

    pub const fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Whether `port` is in the set.
    pub(crate) fn contains(&self, port: u16) -> bool {
        self.allowed.iter().any(|range| range.contains(&port))
    }

    /// One port of the set, every one as likely as the others.
    pub(crate) fn pick(&self, rng: &mut impl Rng) -> Option<u16> {
        if self.total == 0 {
            return None;
        }
        let mut nth = rng.random_range(0..self.total);
        for range in &self.allowed {
            let width = u32::from(*range.end()) - u32::from(*range.start()) + 1;
            if nth < width {
                return Some(port(u32::from(*range.start()) + nth));
            }
            nth -= width;
        }
        None
    }
}

/// A port number that is in range by construction.
fn port(value: u32) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A picked port is inside the allowed set, a thousand times over.
    #[test]
    fn a_picked_port_is_inside_the_allowed_set() {
        let set = PortSet::excluding(&[1024..=39_999, 41_000..=65_535]).unwrap();
        assert_eq!(set.len(), 1000);
        let mut rng = rand::rng();
        for _ in 0..1000 {
            let picked = set.pick(&mut rng).unwrap();
            assert!((40_000..=40_999).contains(&picked), "{picked}");
        }
    }

    #[test]
    fn nothing_excluded_leaves_the_kernel_to_pick() {
        assert_eq!(PortSet::excluding(&[]), None);
    }

    /// Overlapping and unsorted ranges, and one below 1024, count once.
    #[test]
    fn the_allowed_set_counts_each_port_once() {
        let set = PortSet::excluding(&[5000..=5999, 53..=53, 5500..=6500, 4500..=4500]).unwrap();
        assert_eq!(set.len(), 64_512 - 1501 - 1);
    }
}
