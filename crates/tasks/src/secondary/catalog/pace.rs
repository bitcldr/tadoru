//! The pace of the sync of the secondary catalog zones: what holds a sync back, in memory, on the
//! monotonic clock.
//!
//! - **The window** of `NEW_APEXES`: the new names of each sync of every catalog zone in the last
//!   24 hours.
//! - **The ring** of each catalog zone: its syncs in the last 24 hours, at most [`SYNC_DAY`].
//! - **The gap** of each catalog zone: no sync in the [`SYNC_GAP`] after its last one.
//! - **The backoff** of each catalog zone: the wait after a sync that failed, from 60 seconds,
//!   twice as long after each failure, up to an hour, and the number of its next try.
//!
//! The rule of every bound: no path lets a primary add more than `NEW_APEXES` new names, or more
//! than [`SYNC_DAY`] syncs of one catalog zone, in any 24 hours. So a sync whose result is not
//! certain counts as applied, and each entry lasts a full day from a moment that is never before
//! its sync ran. The wall clock plays no part in memory, so a wall clock that moves changes no
//! bound while the task runs.
//!
//! The ledger keeps times of the wall clock, so the task reads it, and stamps its syncs, by the
//! clock of its accounts ([`Accounting`]): one reading of the wall clock that the clock gate
//! trusted, between two readings of the monotonic clock, carried on by the monotonic clock. The
//! moment of the reading is known within those two, so the read of the ledger takes the earliest
//! that the wall clock can read, and a stamp the latest. A wall clock that moves after that moment
//! changes no time that the task reads or writes, but for a stamp, which takes the later of the
//! two clocks.
//!
//! The pace is not always known. At a start it is not known until the clock gate trusts the wall
//! clock and one read of the ledger fills it ([`Pace::start_from`]). After a result that is not
//! certain, or a round that ended abnormally, it is fenced until one read of the rows above the
//! highest revision that memory counted fills it again ([`Pace::fenced_from`]). Until then every
//! bound is spent: the window is full, and so is the ring of each catalog zone.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};
use tadoru_core::Revision;

use config::{Ran, SyncRows, SyncSeen};
use tokio::time::Instant;
use zone::ZoneId;
use zone::catalog::NEW_APEXES;

/// The least time between two syncs of one catalog zone.
pub const SYNC_GAP: Duration = Duration::from_secs(60);

/// The syncs of one catalog zone in a rolling day.
pub const SYNC_DAY: usize = 144;

/// The rolling day of the window and of the rings.
pub(super) const DAY: Duration = Duration::from_secs(24 * 3600);

/// The ledger keeps whole seconds, so a time read from it can be up to a second early.
const MARGIN: Duration = Duration::from_secs(1);

/// The first wait after a failed sync, and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(60);
const RETRY_LAST: Duration = Duration::from_secs(3600);

/// The clock of the accounts of the task: the wall clock `wall` that the clock gate trusted, read
/// between the moments `before` and `after` of the monotonic clock, carried on by the monotonic
/// clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct Accounting {
    wall: SystemTime,
    before: Instant,
    after: Instant,
}

impl Accounting {
    /// The clock of the accounts from one reading `wall` of the wall clock that the gate trusted,
    /// taken between the moments `before` and `after` of the monotonic clock.
    pub(super) fn new(before: Instant, wall: SystemTime, after: Instant) -> Self {
        Self {
            wall,
            before,
            after: after.max(before),
        }
    }

    /// The earliest that the wall clock can read at the moment `now` of the monotonic clock, as if
    /// the reading came at `after`. The read of the ledger takes its cutoff and the ages of its
    /// rows by it, so no row leaves the window before its day ends. It never goes back.
    pub(super) fn low_at(&self, now: Instant) -> SystemTime {
        self.wall + now.saturating_duration_since(self.after)
    }

    /// The latest that the wall clock can read at `now`, as if the reading came at `before`. It
    /// never goes back.
    pub(super) fn high_at(&self, now: Instant) -> SystemTime {
        self.wall + now.saturating_duration_since(self.before)
    }

    /// The stamp of a sync that ends at `now`, where the wall clock reads `wall`: the later of the
    /// latest that the clock of the accounts can read and the wall clock. So a pause around the
    /// reading or a wall clock that stepped back makes no stamp early, and a wall clock that runs
    /// ahead only makes a sync count longer.
    pub(super) fn stamp(&self, wall: SystemTime, now: Instant) -> SystemTime {
        self.high_at(now).max(wall)
    }
}

/// One entry of the window: when it leaves it, the revision of its sync, or `None` for the charge
/// of a result that is not certain, and its new names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Spent {
    until: Instant,
    revision: Option<u64>,
    names: usize,
}

/// One sync in the ring of a catalog zone: when it leaves the ring, and its revision, or `None`
/// for a charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ringed {
    until: Instant,
    revision: Option<u64>,
}

/// The wait of a catalog zone after a failed sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Backoff {
    until: Instant,
    wait: Duration,
}

/// Whether the pace is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filled {
    /// No read of the ledger since the start: every bound is spent.
    Unread,
    /// A result that is not certain, or a round that ended abnormally, at the latest of these
    /// moments: every bound is spent until a read of the ledger.
    Fenced {
        at: Instant,
    },
    Known,
}

/// What holds back an ordinary sync of a catalog zone now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Gate {
    Open,
    /// The pace is not known.
    Unknown,
    /// The ring is full until this moment.
    Day(Instant),
    /// The gap ends at this moment.
    Gap(Instant),
    /// The backoff ends at this moment.
    Backoff(Instant),
}

/// The pace of every secondary catalog zone of the task.
#[derive(Debug)]
pub(super) struct Pace {
    window: Vec<Spent>,
    rings: BTreeMap<ZoneId, Vec<Ringed>>,
    gaps: BTreeMap<ZoneId, Instant>,
    backoffs: BTreeMap<ZoneId, Backoff>,
    attempts: BTreeMap<ZoneId, u32>,
    /// The highest revision of the ledger that memory took into account.
    counted: Option<u64>,
    known: Filled,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            window: Vec::new(),
            rings: BTreeMap::new(),
            gaps: BTreeMap::new(),
            backoffs: BTreeMap::new(),
            attempts: BTreeMap::new(),
            counted: None,
            known: Filled::Unread,
        }
    }
}

impl Pace {
    /// Whether the pace is known, so a sync can pass.
    pub(super) fn known(&self) -> bool {
        self.known == Filled::Known
    }

    /// Whether the pace waits for its first read since the start.
    pub(super) fn unread(&self) -> bool {
        self.known == Filled::Unread
    }

    /// The new names of the window at `now`: the whole bound where the pace is not known.
    pub(super) fn count(&mut self, now: Instant) -> usize {
        if !self.known() {
            return NEW_APEXES;
        }
        self.window.retain(|spent| spent.until > now);
        self.window
            .iter()
            .map(|spent| spent.names)
            .sum::<usize>()
            .min(NEW_APEXES)
    }

    /// The moment the oldest entry of the window leaves it, where one stands.
    pub(super) fn window_frees(&self, now: Instant) -> Option<Instant> {
        self.window
            .iter()
            .map(|spent| spent.until)
            .filter(|until| *until > now)
            .min()
    }

    /// What holds back an ordinary sync of `catalog` at `now`, in the order of the bounds.
    pub(super) fn gate(&mut self, catalog: &ZoneId, now: Instant) -> Gate {
        match self.release_gate(catalog, now) {
            Gate::Open => {}
            held => return held,
        }
        if let Some(end) = self.gaps.get(catalog).filter(|end| **end > now) {
            return Gate::Gap(*end);
        }
        match self
            .backoffs
            .get(catalog)
            .filter(|backoff| backoff.until > now)
        {
            Some(backoff) => Gate::Backoff(backoff.until),
            None => Gate::Open,
        }
    }

    /// What holds back a release of `catalog` at `now`: the pace not known, or the ring. A release
    /// skips the gap and the backoff.
    pub(super) fn release_gate(&mut self, catalog: &ZoneId, now: Instant) -> Gate {
        if !self.known() {
            return Gate::Unknown;
        }
        let ring = self.rings.entry(catalog.clone()).or_default();
        ring.retain(|ringed| ringed.until > now);
        if ring.len() >= SYNC_DAY {
            let frees = ring.iter().map(|ringed| ringed.until).min().unwrap_or(now);
            return Gate::Day(frees);
        }
        Gate::Open
    }

    /// The end of the backoff of `catalog`, where one stands.
    pub(super) fn backoff_end(&self, catalog: &ZoneId) -> Option<Instant> {
        self.backoffs.get(catalog).map(|backoff| backoff.until)
    }

    /// The number of the next try of `catalog`.
    pub(super) fn attempt(&self, catalog: &ZoneId) -> u32 {
        self.attempts.get(catalog).copied().unwrap_or(1)
    }

    /// The try of `catalog` is spent, as the ledger answers a repeat of it: the next try takes the
    /// next number, with no wait.
    pub(super) fn spent(&mut self, catalog: &ZoneId) {
        let attempt = self.attempt(catalog).saturating_add(1);
        self.attempts.insert(catalog.clone(), attempt);
    }

    /// A sync of `catalog` that made `revision` with `names` new names, whose submit returned at
    /// `now`, which is after it ran. Only an applied sync clears the backoff.
    pub(super) fn applied(&mut self, catalog: &ZoneId, revision: u64, names: usize, now: Instant) {
        self.window.push(Spent {
            until: now + DAY,
            revision: Some(revision),
            names,
        });
        self.ring_and_gap(catalog, Some(revision), now);
        self.backoffs.remove(catalog);
        self.counted = Some(
            self.counted
                .map_or(revision, |counted| counted.max(revision)),
        );
    }

    /// A sync of `catalog` that failed for certain at `now`: its try is spent, and its backoff
    /// starts or doubles.
    pub(super) fn failed(&mut self, catalog: &ZoneId, now: Instant) {
        self.spent(catalog);
        let wait = self
            .backoffs
            .get(catalog)
            .map_or(RETRY_FIRST, |backoff| (backoff.wait * 2).min(RETRY_LAST));
        self.backoffs.insert(
            catalog.clone(),
            Backoff {
                until: now + wait,
                wait,
            },
        );
    }

    /// A sync of `catalog` whose result is not certain, at `now`, where the window counted
    /// `before`: it counts as applied with every name that it could add, and the pace is fenced.
    /// Its try is spent, and its backoff starts or doubles.
    pub(super) fn uncertain(&mut self, catalog: &ZoneId, before: usize, now: Instant) {
        self.window.push(Spent {
            until: now + DAY,
            revision: None,
            names: NEW_APEXES.saturating_sub(before),
        });
        self.ring_and_gap(catalog, None, now);
        self.failed(catalog, now);
        self.fence(now);
    }

    /// The pace is fenced at `now`, as after a round that ended abnormally.
    pub(super) fn fence(&mut self, now: Instant) {
        self.known = match self.known {
            Filled::Unread => Filled::Unread,
            Filled::Fenced { at } => Filled::Fenced { at: at.max(now) },
            Filled::Known => Filled::Fenced { at: now },
        };
    }

    /// The highest revision that memory took into account, from which a read of a fence starts.
    pub(super) fn counted(&self) -> u64 {
        self.counted.unwrap_or(0)
    }

    /// The pace of a start, from the syncs that the ledger holds since a day before `wall`, the
    /// clock of the accounts at `now`. Each sync counts a day from its time, held to the moment now
    /// where its time is ahead of that clock, and a sync with no time counts a day from now.
    pub(super) fn start_from(&mut self, read: &SyncRows, wall: SystemTime, now: Instant) {
        for row in read.rows.iter().filter(|row| row.ran != Ran::Not) {
            let left = left_of(row, wall);
            self.take(row, now + left, now + left.saturating_sub(DAY - SYNC_GAP));
        }
        self.counted = read.newest.map(Revision::value);
        self.known = Filled::Known;
    }

    /// The pace after a fence, from the rows that the ledger holds above [`Pace::counted`], read
    /// at `now` with no filter by time. Each such row that can have run counts a day from the
    /// moment of the fence at the earliest, which is after its sync ran, and a failed row counts
    /// nothing. The entries that memory holds keep their moments. Every charge goes, because the
    /// ledger now says what happened. A row at or below [`Pace::counted`] that memory no longer
    /// holds left the window.
    pub(super) fn fenced_from(&mut self, read: &SyncRows, wall: SystemTime, now: Instant) {
        let Filled::Fenced { at } = self.known else {
            return;
        };
        self.window.retain(|spent| spent.revision.is_some());
        for ring in self.rings.values_mut() {
            ring.retain(|ringed| ringed.revision.is_some());
        }
        let counted = self.counted();
        for row in read
            .rows
            .iter()
            .filter(|row| row.ran != Ran::Not && row.revision > Revision::new(counted))
        {
            let left = left_of(row, wall);
            let until = (now + left).max(at + DAY + MARGIN);
            let gap = (now + left.saturating_sub(DAY - SYNC_GAP)).max(at + SYNC_GAP + MARGIN);
            self.take(row, until, gap);
        }
        self.counted = Some(
            (read
                .newest
                .unwrap_or(Revision::new(counted))
                .max(Revision::new(counted)))
            .value(),
        );
        self.known = Filled::Known;
    }

    /// Take `row` into the window, the ring and the gap of its catalog, until `until`, with its
    /// gap until `gap`, where memory holds no entry of its revision.
    fn take(&mut self, row: &SyncSeen, until: Instant, gap: Instant) {
        let revision = Some(row.revision);
        if !self
            .window
            .iter()
            .any(|spent| spent.revision == revision.map(Revision::value))
        {
            self.window.push(Spent {
                until,
                revision: revision.map(Revision::value),
                names: usize::try_from(row.new_names).unwrap_or(NEW_APEXES),
            });
        }
        let ring = self.rings.entry(row.catalog.clone()).or_default();
        if !ring
            .iter()
            .any(|ringed| ringed.revision == revision.map(Revision::value))
        {
            ring.push(Ringed {
                until,
                revision: revision.map(Revision::value),
            });
        }
        let end = self.gaps.entry(row.catalog.clone()).or_insert(gap);
        *end = (*end).max(gap);
    }

    /// An entry of the ring of `catalog` and the start of its gap, at `now`.
    fn ring_and_gap(&mut self, catalog: &ZoneId, revision: Option<u64>, now: Instant) {
        self.rings.entry(catalog.clone()).or_default().push(Ringed {
            until: now + DAY,
            revision,
        });
        self.gaps.insert(catalog.clone(), now + SYNC_GAP);
    }

    /// Forget each catalog zone that `kept` does not hold, but for its entries of the window.
    pub(super) fn keep(&mut self, kept: &dyn Fn(&ZoneId) -> bool) {
        self.backoffs.retain(|id, _| kept(id));
        self.attempts.retain(|id, _| kept(id));
    }
}

/// How long `row` stays in the window from now, by `wall`, the clock of the accounts now: a day
/// and a second from its time, held between that and a second, and a full day and a second where
/// it has no time or a time ahead of that clock.
fn left_of(row: &SyncSeen, wall: SystemTime) -> Duration {
    let age = row
        .at
        .and_then(|at| u64::try_from(at.value()).ok())
        .map(|at| SystemTime::UNIX_EPOCH + Duration::from_secs(at))
        .and_then(|at| wall.duration_since(at).ok())
        .unwrap_or(Duration::ZERO)
        .min(DAY);
    (DAY + MARGIN).saturating_sub(age)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
