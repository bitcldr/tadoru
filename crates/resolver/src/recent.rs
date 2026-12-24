//! What one upstream did in the last hour: how fast it answered, how often it failed, and how often
//! a race dropped it before it answered.
//!
//! The counts are in 13 slots of 5 minutes: the open slot and the 12 before it. A read adds whole
//! slots, so it covers the time since the start of the oldest one: 60 to 65 minutes, or less where
//! the count began later. The slots count from a monotonic clock, so a step of the clock on the wall
//! moves no sample.
//!
//! Each count is one word: the number of its 5 minutes in the high half, and the count in the low
//! half. So nothing clears a slot when its time comes again. A writer that finds the number of
//! earlier minutes in the word starts at 1, and a read passes over a word whose minutes are not in
//! its hour. A writer that finds the number of later minutes drops its sample: the word is of a slot
//! at least 13 after its own, so no read in that later slot counts the sample.
//!
//! # The memory ordering
//!
//! Every access is `Relaxed`. There is no lock, and each of these holds without a stronger order:
//!
//! - No sample is lost to another writer of the same 5 minutes, until the count is full. A write is a
//!   compare-and-swap that tries again until it wins. All the writes of one word have one order,
//!   whatever their `Ordering` is, and a compare-and-swap that wins read the write just before its
//!   own in that order. So two writers that meet add 2, at the turn of a slot too. The load before it
//!   can be old, and the exchange can also fail with no other writer there. Each failure gives the
//!   word to try again with, which can be the same word.
//! - The minutes and the count of a word always belong together, because they are one word. In two
//!   words, no `Ordering` keeps them a pair: a slot can turn between the two loads. That needs a lock
//!   or a sequence number.
//! - The number of the minutes in a word never goes back. Each write reads the word that it
//!   replaces, and writes no smaller number.
//! - A word guards no other memory. No reader takes a pointer, a length or a flag from it, so there
//!   is nothing that `Release` must publish.
//! - A read is no picture of one moment. It loads one word after another while writers go on, so it
//!   can hold a sample and miss an earlier one of another count. No `Ordering` changes this. The sums
//!   stay right among themselves, because [`Figures::asked`] adds what the same read found.
//! - A read finds each write that comes before it on the same thread, or by a join, a channel or a
//!   lock between the two threads, or it finds a later write of the same word. The order comes from
//!   that join, channel or lock. With none of them, a read can miss a write that is done.
//!
//! A read that takes its time just before the turn of a slot, and loads a word just after it, can
//! find later minutes there, where a sample of that count came first. It counts neither them nor the
//! oldest 5 minutes, which that word held before. So one read can have the oldest 5 minutes in some
//! bands and not in others, and [`Figures::since`] still gives their start.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tadoru_core::bands::{BANDS, Sums, band_of};
use tokio::time::Instant;

/// How long one slot is, in seconds.
const SLOT_SECONDS: u64 = 300;

/// How many slots there are: the open one, and an hour of full ones.
const SLOTS: usize = 13;

/// How long the full slots of a read are together, which every read past the first hour covers.
pub const LAST_HOUR: Duration = Duration::from_secs((SLOTS as u64 - 1) * SLOT_SECONDS);

/// How many counts one slot has: one for each band of time, then the two of [`FAILED`] and
/// [`DROPPED`].
const COUNTS: usize = BANDS + 2;

/// The place of the failures in a slot.
const FAILED: usize = BANDS;

/// The place of the dropped attempts in a slot.
const DROPPED: usize = BANDS + 1;

/// How one attempt against an upstream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// A usable reply came after this time.
    Answered(Duration),
    /// No usable reply came: silence for the whole timeout, a failure code, a reply that the rules
    /// refuse, a broken connection or certificate, or a route that the transport does not take.
    Failed,
    /// Another upstream won the race, and this attempt was dropped before its reply.
    Dropped,
}

/// The counts of the last hour of one upstream.
#[derive(Debug)]
pub(crate) struct Recent {
    /// The instant that the slots count from.
    base: Instant,
    slots: [[AtomicU64; COUNTS]; SLOTS],
}

/// What one upstream did in the hour before a read, from [`crate::UpstreamHealth::last_hour`].
///
/// Some attempts are in no count: one that a shortage of this machine stopped, one whose connection
/// broke or was refused before the question left on a plain socket, and one that the caller
/// cancelled. The probes of the server are no attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figures {
    /// The start of the time that the counts cover.
    pub since: Instant,
    /// The attempts with a usable reply.
    pub answered: u64,
    /// The attempts with none: a timeout, a failure code, a reply that the rules refuse, such as a
    /// referral, a broken connection or certificate, or a route that the transport does not take.
    pub failed: u64,
    /// The attempts that a race dropped.
    pub dropped: u64,
    /// The times of the usable replies alone, by band.
    pub times: Sums,
}

impl Figures {
    /// The attempts that count: the answered, the failed and the dropped ones.
    pub fn asked(&self) -> u64 {
        self.answered + self.failed + self.dropped
    }
}

/// One count as its word holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Count {
    /// Which 5 minutes since the base the count is of.
    minutes: u32,
    count: u32,
}

impl Count {
    const fn from_bits(bits: u64) -> Self {
        // Each half fits in its field.
        #[allow(clippy::cast_possible_truncation)]
        Self {
            minutes: (bits >> 32) as u32,
            count: bits as u32,
        }
    }

    const fn bits(self) -> u64 {
        ((self.minutes as u64) << 32) | self.count as u64
    }

    /// This count after one more sample of `minutes`, or `None` where the word stays as it is: it is
    /// of later minutes, or its count is full. So a count never runs into the half of the minutes.
    const fn after(self, minutes: u32) -> Option<Self> {
        let count = if self.minutes > minutes {
            None
        } else if self.minutes == minutes {
            self.count.checked_add(1)
        } else {
            Some(1)
        };
        match count {
            Some(count) => Some(Self { minutes, count }),
            None => None,
        }
    }
}

impl Recent {
    /// No sample yet, from `now` on.
    pub(crate) const fn new(now: Instant) -> Self {
        Self {
            base: now,
            slots: [const { [const { AtomicU64::new(0) }; COUNTS] }; SLOTS],
        }
    }

    /// Count `attempt`, which ended at `now`. `now` is never before the instant that
    /// [`Recent::new`] took.
    pub(crate) fn record(&self, attempt: Attempt, now: Instant) {
        let place = match attempt {
            Attempt::Answered(took) => band_of(i64::try_from(took.as_micros()).unwrap_or(i64::MAX)),
            Attempt::Failed => FAILED,
            Attempt::Dropped => DROPPED,
        };
        let minutes = self.minutes(now);
        // An error says that the word stays as it is: the sample is too old, or the count is full.
        let _ = self.slots[minutes as usize % SLOTS][place].try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |bits| Count::from_bits(bits).after(minutes).map(Count::bits),
        );
    }

    /// The counts of the open 5 minutes at `now` and of the hour before them, each slot as a whole.
    /// `now` is never before the instant that [`Recent::new`] took.
    pub(crate) fn read(&self, now: Instant) -> Figures {
        let newest = self.minutes(now);
        let oldest = newest.saturating_sub(SLOTS as u32 - 1);
        let mut sums = [0_u64; COUNTS];
        for slot in &self.slots {
            for (sum, word) in sums.iter_mut().zip(slot) {
                let held = Count::from_bits(word.load(Ordering::Relaxed));
                if (oldest..=newest).contains(&held.minutes) {
                    *sum += u64::from(held.count);
                }
            }
        }
        let mut bands = [0; BANDS];
        bands.copy_from_slice(&sums[..BANDS]);
        Figures {
            since: self.base + Duration::from_secs(u64::from(oldest) * SLOT_SECONDS),
            answered: bands.iter().sum(),
            failed: sums[FAILED],
            dropped: sums[DROPPED],
            times: Sums::from(bands),
        }
    }

    /// Which 5 minutes since the base `now` is in. The number has room for 40,000 years.
    fn minutes(&self, now: Instant) -> u32 {
        let since = now.saturating_duration_since(self.base);
        u32::try_from(since.as_secs() / SLOT_SECONDS).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests;
