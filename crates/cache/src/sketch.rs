//! How often a name has been asked for, in a fixed amount of memory.
//!
//! Eviction alone loses under a flood. Every newcomer displaces something, so a
//! stream of names that will never be asked for again empties the cache of the
//! entries answering real traffic. Admission is what stops that: a newcomer
//! takes an existing entry's place only when it has been asked for more often,
//! and a flood of unique names leaves every one of them at a count of one.
//!
//! This is the counting half of TinyLFU. Naming it is useful because the
//! failure modes are written down: it over-counts, never under-counts, and it
//! forgets what was popular a long time ago.
//!
//! See `docs/02-forwarder-and-cache/02-l1-cache.md`.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// How many counters each key touches.
///
/// Four rows, each indexed by a different function of the key. An estimate is
/// the smallest of the four, so another key colliding in one row cannot inflate
/// the answer unless it collides in all four.
pub(crate) const ROWS: usize = 4;

/// What one cached name is assumed to cost, for sizing this table.
///
/// The cache is bounded in bytes and has no fixed number of entries, so the
/// count the sketch needs has to be estimated from somewhere. A name with one
/// small record set accounts for a few hundred bytes, and 256 is the round
/// number below that: it errs toward a larger table, which costs memory and
/// buys accuracy, rather than a smaller one that would collide.
pub(crate) const NOMINAL_ENTRY: usize = 256;

/// Bounds on the width, so a tiny cache still counts and an enormous one does
/// not spend all its memory counting.
///
/// The smallest table is `MIN_WIDTH * ROWS` bytes, which is why a shard has a
/// floor on its budget: a bound smaller than the fixed cost of enforcing it
/// cannot be met. `Cache::MIN_SHARD_BYTES` is that floor.
pub(crate) const MIN_WIDTH: usize = 64;
const MAX_WIDTH: usize = 1 << 20;

/// How many increments the table takes before every counter is halved, as a
/// multiple of its width.
///
/// Without the halving, a name that was popular yesterday keeps out a name that
/// is popular now: its count never falls, and a newcomer can never beat it.
const AGE_AFTER: u64 = 10;

/// A count-min sketch of how often each key has been asked for.
///
/// The counters are atomic and written with relaxed ordering, so a lookup can
/// increment them while holding only the shard's **read** lock. Two increments
/// that race lose one of the two, and a count that is short by one changes
/// nothing: this is a frequency estimate that decides which of two names to
/// keep, not a ledger.
#[derive(Debug)]
pub(crate) struct Sketch {
    /// `ROWS` rows of `width` counters, one row after another.
    counters: Vec<AtomicU8>,
    width: usize,
    /// Increments since the last halving.
    seen: AtomicU64,
    age_at: u64,
}

impl Sketch {
    /// A sketch sized for a shard holding `budget` bytes.
    pub(crate) fn for_budget(budget: usize) -> Self {
        let width = (budget / NOMINAL_ENTRY).clamp(MIN_WIDTH, MAX_WIDTH);
        Self {
            counters: (0..width * ROWS).map(|_| AtomicU8::new(0)).collect(),
            width,
            seen: AtomicU64::new(0),
            age_at: (width as u64).saturating_mul(AGE_AFTER),
        }
    }

    /// Record that this key was asked for.
    ///
    /// Called on every lookup, hit or miss. A miss is the interesting one: it
    /// is how a name that is not in the cache earns its way in.
    pub(crate) fn record(&self, hash: u64) {
        for row in 0..ROWS {
            let cell = &self.counters[self.index(hash, row)];
            // Saturating rather than wrapping. A counter that wrapped to zero
            // would make the most popular name in the cache look like the least
            // popular, which is the one mistake this must not make. Spelled
            // with `checked_add` because `then_some` computes its argument
            // whether the condition holds or not, so the obvious version
            // overflows at the top of the range.
            let _ = cell.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_add(1)
            });
        }

        if self.seen.fetch_add(1, Ordering::Relaxed) + 1 >= self.age_at {
            self.age();
        }
    }

    /// How often this key looks to have been asked for.
    ///
    /// The smallest of its four counters. Collisions can only push a counter
    /// up, so the smallest is the closest to the truth, and the answer is never
    /// less than the real count.
    pub(crate) fn estimate(&self, hash: u64) -> u8 {
        (0..ROWS)
            .map(|row| self.counters[self.index(hash, row)].load(Ordering::Relaxed))
            .min()
            .unwrap_or(0)
    }

    /// Bytes this table owns, so the bound can see it.
    pub(crate) fn heap_size(&self) -> usize {
        self.counters.capacity() * size_of::<AtomicU8>()
    }

    /// Halve every counter, so what was popular long ago stops winning.
    ///
    /// One thread does this and the others carry on counting. A few increments
    /// land in the middle of it and survive undivided, which costs nothing: the
    /// point is that every count falls together, not that they fall at one
    /// instant.
    fn age(&self) {
        // Whoever takes the count back to zero does the work, and the others
        // find it already at zero and leave.
        //
        // `fetch_update` and not a single `compare_exchange`. A comparison
        // against the exact threshold loses the moment two threads increment
        // past it before either elects itself: neither sees the value it is
        // comparing against, the count never returns to zero, and the sketch
        // stops ageing for good. Found by review.
        if self
            .seen
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |seen| {
                (seen >= self.age_at).then_some(0)
            })
            .is_err()
        {
            return;
        }
        for cell in &self.counters {
            let _ = cell.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                Some(count / 2)
            });
        }
    }

    /// Where this key's counter sits in one row.
    ///
    /// The row is mixed into the hash and the result is stirred again, so each
    /// row sees a value unrelated to the others. Four separate hashes of the
    /// name would be better and would cost four hashes; this is the usual trade
    /// and it keeps the rows from agreeing about a collision.
    ///
    /// The first version added a multiple of one half of the hash to the other
    /// half. That ties the low bit of the index to the low bit of the hash in
    /// every even row, and the shard was chosen from those same low bits, so
    /// half of each of those rows was unreachable. Found by review.
    fn index(&self, hash: u64, row: usize) -> usize {
        let mut mixed = hash ^ (row as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        mixed ^= mixed >> 33;
        mixed = mixed.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        mixed ^= mixed >> 29;
        row * self.width + (mixed as usize) % self.width
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sketch() -> Sketch {
        Sketch::for_budget(64 * 1024)
    }

    #[test]
    fn a_key_that_is_asked_for_counts_higher_than_one_that_is_not() {
        let sketch = sketch();
        for _ in 0..10 {
            sketch.record(1234);
        }
        sketch.record(5678);

        assert!(sketch.estimate(1234) > sketch.estimate(5678));
    }

    #[test]
    fn a_key_never_seen_counts_zero_or_close_to_it() {
        let sketch = sketch();
        for n in 0..100 {
            sketch.record(n);
        }
        // Not "exactly zero": a collision can lift an unseen key, and the
        // sketch is allowed to over-count. It must not over-count by much.
        assert!(sketch.estimate(u64::MAX / 3) <= 1);
    }

    /// A flood of unique names leaves every one of them at one, which is what
    /// makes them lose to anything real.
    #[test]
    fn a_flood_of_unique_keys_leaves_them_all_low() {
        let sketch = sketch();
        for n in 0..5_000u64 {
            sketch.record(n.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        let popular = 42u64;
        for _ in 0..20 {
            sketch.record(popular);
        }

        let flooded = sketch.estimate(7u64.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        assert!(
            sketch.estimate(popular) > flooded,
            "a flooded key counted {flooded}, as high as one asked for twenty times"
        );
    }

    /// Without ageing, a name that was popular yesterday keeps out a name that
    /// is popular now.
    #[test]
    fn counts_fall_over_time() {
        let sketch = Sketch::for_budget(MIN_WIDTH * NOMINAL_ENTRY);
        for _ in 0..40 {
            sketch.record(99);
        }
        let before = sketch.estimate(99);

        // Enough traffic to cross the ageing threshold.
        for n in 0..sketch.age_at {
            sketch.record(n.wrapping_mul(31).wrapping_add(1000));
        }

        assert!(
            sketch.estimate(99) < before,
            "the count did not fall: {before} then {}",
            sketch.estimate(99)
        );
    }

    /// A counter that wrapped would make the most popular name look like the
    /// least popular, which is the one mistake this must not make.
    #[test]
    fn a_counter_saturates_rather_than_wrapping() {
        // No ageing in the way: a width this small ages often, so the test
        // drives one key hard and checks it never reads as zero.
        let sketch = sketch();
        for _ in 0..10_000 {
            sketch.record(7);
            assert!(sketch.estimate(7) > 0, "a counter wrapped to zero");
        }
    }

    /// Ageing must not stop because two threads crossed the threshold at once.
    ///
    /// The count is put past the threshold by hand, because that is the state
    /// two threads produce and one thread never does: calling `record` in a
    /// loop stops at the threshold exactly, every time, and so cannot reach the
    /// case. The first version compared against that exact value and stopped
    /// ageing for good once anything went past it.
    #[test]
    fn ageing_survives_the_threshold_being_passed() {
        let sketch = Sketch::for_budget(MIN_WIDTH * NOMINAL_ENTRY);
        for _ in 0..30 {
            sketch.record(4242);
        }
        let before = sketch.estimate(4242);

        sketch.seen.store(sketch.age_at + 7, Ordering::Relaxed);
        sketch.age();

        assert!(
            sketch.estimate(4242) < before,
            "the counter never fell: {before} then {}",
            sketch.estimate(4242)
        );
        assert_eq!(
            sketch.seen.load(Ordering::Relaxed),
            0,
            "the count was not taken back, so the next ageing cannot happen"
        );
    }

    /// Every counter in a row must be reachable. The first version made each
    /// row's offset odd, which put half of some rows out of reach and made the
    /// table smaller than it looked.
    #[test]
    fn a_row_uses_all_of_its_counters() {
        let sketch = Sketch::for_budget(MIN_WIDTH * NOMINAL_ENTRY);
        let mut reached = vec![std::collections::HashSet::new(); ROWS];

        for n in 0..100_000u64 {
            let hash = n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for (row, seen) in reached.iter_mut().enumerate() {
                seen.insert(sketch.index(hash, row) - row * sketch.width);
            }
        }

        for (row, seen) in reached.iter().enumerate() {
            assert_eq!(
                seen.len(),
                sketch.width,
                "row {row} reaches {} of {} counters",
                seen.len(),
                sketch.width
            );
        }
    }

    /// The shard is chosen from the low bits of the same hash, so every key
    /// arriving at one shard shares them. The rows must still spread.
    #[test]
    fn keys_that_share_their_low_bits_still_spread() {
        let sketch = Sketch::for_budget(MIN_WIDTH * NOMINAL_ENTRY);
        let mut reached = vec![std::collections::HashSet::new(); ROWS];

        for n in 0..100_000u64 {
            // The bottom three bits fixed, as an eight-shard cache would fix
            // them.
            let hash = (n << 3) | 0b101;
            for (row, seen) in reached.iter_mut().enumerate() {
                seen.insert(sketch.index(hash, row) - row * sketch.width);
            }
        }

        for (row, seen) in reached.iter().enumerate() {
            assert!(
                seen.len() * 4 > sketch.width * 3,
                "row {row} reaches only {} of {} counters for one shard",
                seen.len(),
                sketch.width
            );
        }
    }

    #[test]
    fn the_table_is_sized_from_the_budget_and_bounded() {
        assert_eq!(Sketch::for_budget(0).width, MIN_WIDTH);
        assert_eq!(
            Sketch::for_budget(MIN_WIDTH * NOMINAL_ENTRY).width,
            MIN_WIDTH
        );
        assert_eq!(Sketch::for_budget(1024 * NOMINAL_ENTRY).width, 1024);
        assert_eq!(Sketch::for_budget(usize::MAX).width, MAX_WIDTH);
    }
}
